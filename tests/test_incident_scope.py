"""Offline tests for incident.scope, built from the shapes seen live on case 28818."""

import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

from secops_engine_sdk.engine.domain import (
    CasePriority,
    CaseSearchBatch,
    CaseSearchResultItem,
    IdentityGroup,
    IdentityResolution,
    UdmAggregateResult,
    UdmAggregateRow,
)
import secops_engine_sdk.engine.workflows.incident_scope as mod
from secops_engine_sdk.engine.workflows.incident_scope import IncidentScopeWorkflow

SID = "s-1-5-21-3104829101-1940281102-884120501-1107"
D1, D2 = datetime(2026, 12, 26, tzinfo=timezone.utc), datetime(2027, 1, 1, tzinfo=timezone.utc)

PERSON = IdentityGroup(kind="user", canonical=SID, resolved_by="ecg",
                       aliases={"userid": ["dani.h"], "email": ["dani.h@cymbalgroup.com"], "windows_sid": [SID.upper()]},
                       soar_entities=["dani.h", "Dani H."])
HOST = IdentityGroup(kind="host", canonical="cym-hq-adm-003$", resolved_by="ecg",
                     aliases={"hostname": ["CYM-HQ-ADM-003"], "asset_id": ["CYM-HQ-ADM-003$"], "ip": ["10.100.10.17"]})


def _row(dims, bucket, count):
    return UdmAggregateRow(dims=dims, bucket=bucket, count=count)


def _aggregate(filter, group_by, **_kw):  # noqa: A002 - mirrors aggregate_udm's keyword
    rows = []
    if filter.startswith("principal.user.userid"):
        rows = [_row({"principal.hostname": "cym-hq-adm-003"}, D1, 500),
                _row({"principal.hostname": "CYM-HQ-ADM-003"}, D2, 400),
                _row({"principal.hostname": "cym-hq-dc01.corp.cymbalgroup.com"}, D2, 70),
                _row({"principal.hostname": None}, D2, 5)]
    elif filter.startswith("target.user.userid"):
        rows = [_row({"principal.hostname": None, "target.hostname": "CYM-IT-JUMP01"}, D2, 7)]
    elif filter.startswith("principal.hostname"):
        rows = [_row({"principal.user.userid": "dani.h"}, D2, 1126),
                _row({"principal.user.userid": "system"}, D2, 90)]  # noisy, dropped
    return UdmAggregateResult(rows=rows, time_window={"startTime": "2026-12-25T00:00:00Z", "endTime": "2027-01-01T00:00:00Z"})


def _case(cid, closed=False):
    return CaseSearchResultItem(case_id=cid, title=f"c{cid}", create_time=None, priority=CasePriority.HIGH,
                                stage="Triage", is_closed=closed)


def _workflow(groups, aggregate=_aggregate):
    search = MagicMock()
    search.execute.side_effect = lambda q: CaseSearchBatch(
        results=[_case("28818"), _case("27508"), _case("27000", closed=True)]
        + ([_case("27739")] if "dani" in q.query_text.lower() else []),
        total_count=3, page_size=50, page_number=0)
    alerts = [SimpleNamespace(case_alert_id="134022", display_name="ransomware", attached_playbook_name="IR playbook",
                              playbook_status="PENDING_FOR_USER"),
              SimpleNamespace(case_alert_id="134023", display_name="scc", attached_playbook_name="triage",
                              playbook_status="COMPLETED")]
    wf = IncidentScopeWorkflow(lambda cid: IdentityResolution(case_id=cid, groups=list(groups)), aggregate, search,
                               lambda cid: SimpleNamespace(alerts=alerts))
    return wf, search


class IncidentScopeOffline(unittest.TestCase):
    def test_case_28818_shape(self) -> None:
        wf, _ = _workflow([PERSON, HOST])
        s = wf.execute("28818")
        self.assertEqual(s.new_hosts, ["cym-hq-dc01", "cym-it-jump01"])
        self.assertEqual(s.new_users, [])
        self.assertIn("dani.h", s.affected_users)  # readable label, not the SID
        fp = {(f.identity_label, f.counterpart): f for f in s.footprints}
        own = fp[("dani.h", "cym-hq-adm-003")]
        self.assertEqual((own.event_count, own.first_seen, own.last_seen, own.in_case), (900, D1, D2, True))
        self.assertEqual(sorted(own.observed_forms), ["CYM-HQ-ADM-003", "cym-hq-adm-003"])  # case variants merged
        self.assertFalse(any(f.counterpart == "system" for f in s.footprints))
        self.assertEqual(s.window_start, "2026-12-25T00:00:00Z")
        self.assertEqual([p["case_alert_id"] for p in s.pending_playbooks], ["134022"])

    def test_every_alias_and_case_variant_is_queried(self) -> None:
        seen = []
        wf, _ = _workflow([PERSON, HOST], aggregate=lambda **kw: (seen.append(kw["filter"]), _aggregate(**kw))[1])
        wf.execute("1")
        user_filter = next(f for f in seen if f.startswith("principal.user.userid"))
        self.assertIn('"dani.h"', user_filter)
        self.assertIn('"DANI.H"', user_filter)
        host_filter = next(f for f in seen if f.startswith("principal.hostname"))
        self.assertIn('"cym-hq-adm-003"', host_filter)
        self.assertIn('"CYM-HQ-ADM-003"', host_filter)

    def test_related_open_cases_ranked_by_shared_identities(self) -> None:
        wf, _ = _workflow([PERSON, HOST])
        s = wf.execute("28818")
        ids = [c["case_id"] for c in s.related_open_cases]
        self.assertEqual(ids[0], "27508")  # shares both identities
        self.assertNotIn("28818", ids)  # the case itself
        self.assertNotIn("27000", ids)  # closed
        self.assertEqual(s.related_open_cases[0]["shared_identities_count"], 2)

    def test_query_errors_are_recorded(self) -> None:
        def boom(**_kw):
            raise RuntimeError("HTTP 429")
        wf, _ = _workflow([PERSON], aggregate=boom)
        s = wf.execute("1")
        self.assertTrue(s.query_errors)
        self.assertTrue(all("429" in v for v in s.query_errors.values()))

    def test_query_cap_reports_truncation(self) -> None:
        users = [IdentityGroup(kind="user", canonical=f"u{i}", aliases={"userid": [f"u{i}"]}) for i in range(20)]
        wf, _ = _workflow(users)
        s = wf.execute("1", include_related_cases=False)
        self.assertEqual(s.queries_run, mod.MAX_AGGREGATE_QUERIES)
        self.assertEqual(len(s.truncated_queries), 40 - mod.MAX_AGGREGATE_QUERIES)


if __name__ == "__main__":
    unittest.main()
