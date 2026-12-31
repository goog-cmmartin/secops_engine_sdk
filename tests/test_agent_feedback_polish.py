"""Agent-feedback polish: CaseAlertSummary.siem_alert_id and the resolver (siemAlertId first,
de_ and sa_ IDs), TINA lookup by case alert, triage precedent entity selection (skip
non-observable/noisy, cap, fewer workers), UDMEvent-wrapped alert events, and case field
aliases. Field behaviour verified live 2026-12-31 (siemAlertId on every sampled case alert)."""

import unittest
from types import SimpleNamespace
from typing import Any, List
from unittest.mock import MagicMock

from secops_engine_sdk.engine.domain import (
    AlertInvestigation,
    CaseAlertSummary,
    InvolvedEntitySummary,
    UDMEvent,
)
from secops_engine_sdk.engine.workflows import case_triage
from secops_engine_sdk.engine.workflows.alert_investigation import InvestigateAlertWorkflow
from secops_engine_sdk.engine.workflows.case_triage import _analyze_precedents, select_precedent_entities
from secops_engine_sdk.engine.workflows.tina_investigation import (
    GetAlertLatestTinaInvestigationWorkflow,
    resolve_siem_alert_id,
)

UUID = "99e27d2b-55ef-bb89-0aa3-41e94acb330c"
SA = "sa_a8c91971-b445-57a6-a879-ba70f2ac955f"
IDENT = f"VSSADMIN_GCHRONICLE_DE_{UUID.upper()}__GCTI_FINDING"


def _alert(**kw: Any) -> CaseAlertSummary:
    base = dict(name="projects/p/locations/us/instances/c/cases/1/caseAlerts/2", identifier=IDENT, display_name="d",
                priority="HIGH", status="OPEN")
    base.update(kw)
    return CaseAlertSummary(**base)


class SiemAlertId(unittest.TestCase):
    def test_property_prefers_raw_field_then_identifier(self) -> None:
        self.assertEqual(_alert(raw={"siemAlertId": SA}).siem_alert_id, SA)
        self.assertEqual(_alert().siem_alert_id, f"de_{UUID}")
        self.assertIsNone(_alert(identifier="PHISHING_EML_1").siem_alert_id)

    def test_resolver_forms(self) -> None:
        cases = [
            (f"de_{UUID}", f"de_{UUID}"), (SA.upper(), SA), (IDENT, f"de_{UUID}"),
            (_alert(raw={"siemAlertId": SA}, identifier="PHISHING_EML_1"), SA),
            (_alert(), f"de_{UUID}"),
            ({"siemAlertId": SA, "identifier": "PHISHING"}, SA), ({"identifier": IDENT}, f"de_{UUID}"),
            (SimpleNamespace(identifier=IDENT), f"de_{UUID}"),
        ]
        for value, expected in cases:
            with self.subTest(value=value):
                self.assertEqual(resolve_siem_alert_id(value), expected)
        for bad in ("PHISHING_EML_1", "", None, {"identifier": "x"}, "xx_" + UUID):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                resolve_siem_alert_id(bad)

    def test_tina_lookup_accepts_case_alert_and_passes_other_strings(self) -> None:
        ad = MagicMock()
        ad.get_alert_latest_investigation.return_value = None
        wf = GetAlertLatestTinaInvestigationWorkflow(ad)
        wf.execute(_alert(raw={"siemAlertId": SA}))
        self.assertEqual(ad.get_alert_latest_investigation.call_args.args, (SA,))
        wf.execute(IDENT)
        self.assertEqual(ad.get_alert_latest_investigation.call_args.args, (f"de_{UUID}",))
        wf.execute("  custom-id  ")
        self.assertEqual(ad.get_alert_latest_investigation.call_args.args, ("custom-id",))
        for bad in ("", "  ", None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                wf.execute(bad)
        with self.assertRaises(ValueError):
            wf.execute(SimpleNamespace(identifier="no id here"))

    def test_investigate_alert_uses_siem_alert_id_field(self) -> None:
        ad = MagicMock()
        ad.get_case_alert.return_value = {"name": "cases/1/caseAlerts/2", "identifier": "PHISHING_EML_1",
                                          "siemAlertId": SA}
        ad.list_alert_entities.return_value = []
        ad.get_siem_alert.return_value = {"collectionElements": []}
        inv = InvestigateAlertWorkflow(ad).execute("cases/1/caseAlerts/2")
        self.assertEqual((inv.siem_alert_id, ad.get_siem_alert.call_args.args), (SA, (SA,)))


def _ent(ident: str, etype: str, suspicious: bool = False) -> InvolvedEntitySummary:
    return InvolvedEntitySummary(identifier=ident, display_name=ident, entity_type=etype, is_suspicious=suspicious)


class PrecedentSelection(unittest.TestCase):
    def test_skips_ranks_and_caps(self) -> None:
        ents = ([_ent(f"CVE-2024-{i:04d}", "CVE") for i in range(45)]
                + [_ent("SYSTEM", "USERUNIQNAME"), _ent("4120", "GENERICENTITY"), _ent("12345", "HOSTNAME"),
                   _ent("cmd.exe", "FILENAME"), _ent("10.0.0.5", "ADDRESS"), _ent("ab", "HOSTNAME"),
                   _ent("lin-zeek-01", "HOSTNAME"), _ent("lin-zeek-01", "HOSTNAME"),
                   _ent("evil.example", "DOMAIN", suspicious=True), _ent("dani.h", "USERUNIQNAME"),
                   _ent("8.8.4.4", "ADDRESS")])
        chosen, skipped = select_precedent_entities(ents, limit=3)
        # Private IPs are real internal observables and are kept; equal ranks keep input order.
        # Noisy: SYSTEM, 12345 (digits only), cmd.exe, 8.8.4.4 (public DNS in NOISY_IPS).
        self.assertEqual(list(chosen), ["evil.example", "10.0.0.5", "dani.h"])
        self.assertEqual(skipped, {"type": 46, "noisy": 4, "over_limit": 1})

    def test_analyze_uses_selection_workers_and_reports(self) -> None:
        search = MagicMock()
        search.execute.return_value = SimpleNamespace(results=[])
        seen_workers: List[int] = []
        real_pool = case_triage.ThreadPoolExecutor

        def pool(max_workers: int):
            seen_workers.append(max_workers)
            return real_pool(max_workers=max_workers)

        case_triage.ThreadPoolExecutor = pool  # type: ignore[assignment]
        try:
            ents = [_ent(f"CVE-2024-{i:04d}", "CVE") for i in range(45)] + [_ent(f"host-{i}", "HOSTNAME") for i in range(30)]
            summary = _analyze_precedents("1", "", ents, search)
        finally:
            case_triage.ThreadPoolExecutor = real_pool  # type: ignore[assignment]
        self.assertEqual(search.execute.call_count, 20)
        self.assertEqual(seen_workers, [3])
        self.assertEqual((summary.entities_searched_count, summary.entities_skipped),
                         (20, {"type": 45, "noisy": 0, "over_limit": 10}))
        self.assertTrue(any("skipped 45 non-observable" in n for n in summary.precedent_notes))


class EventsAndAliases(unittest.TestCase):
    def test_alert_events_are_udmevents_with_both_shapes(self) -> None:
        ad = MagicMock()
        ad.get_case_alert.return_value = {"name": "cases/1/caseAlerts/2", "identifier": IDENT}
        ad.list_alert_entities.return_value = []
        ad.get_siem_alert.return_value = {"collectionElements": [{"label": "e", "references": [
            {"id": "r1", "event": {"metadata": {"eventType": "PROCESS_LAUNCH", "eventTimestamp": "2026-12-31T08:57:46Z"},
                                   "principal": {"hostname": "h1"}}}]}]}
        inv = InvestigateAlertWorkflow(ad).execute("cases/1/caseAlerts/2")
        ev = inv.associated_events[0]
        self.assertIsInstance(ev, UDMEvent)
        self.assertIsInstance(ev, dict)
        self.assertEqual((ev["label"], ev["id"]), ("e", "r1"))
        self.assertEqual(ev["event"]["metadata"]["eventType"], "PROCESS_LAUNCH")
        self.assertEqual(ev["metadata"]["eventType"], "PROCESS_LAUNCH")
        self.assertEqual(ev.event_type, "PROCESS_LAUNCH")
        self.assertEqual(ev.get_field("principal.hostname"), "h1")
        self.assertIn("UDMEvent", AlertInvestigation.__doc__ or "")

    def test_case_field_aliases(self) -> None:
        from secops_engine_sdk.engine.domain import CaseSearchResultItem, CaseTriageAssessment

        item = CaseSearchResultItem.__new__(CaseSearchResultItem)
        item.title, item.alerts_count = "T", 4
        self.assertEqual((item.alert_count, item.display_name), (4, "T"))
        tri = CaseTriageAssessment.__new__(CaseTriageAssessment)
        tri.title = "T2"
        self.assertEqual(tri.display_name, "T2")


if __name__ == "__main__":
    unittest.main()
