"""alert.investigate UDM events: associated_events read from the linked SIEM alert's
collectionElements (verified live 2026-12-31 for curated ur_ and custom ru_ rules), the
include_events switch, reported (not hidden) failures, the adapter request, facade and CLI,
and the MCP parity record for the SOAR connector event tools."""

import argparse
import io
import pathlib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

from secops_engine_sdk.adapters import GoogleSecOpsAdapter
from secops_engine_sdk.engine.domain import AlertInvestigation
from secops_engine_sdk.engine.workflows.alert_investigation import InvestigateAlertWorkflow

INST = "projects/123/locations/us/instances/cust"
ALERT_NAME = "projects/p/locations/us/instances/cust/cases/28695/caseAlerts/133348"
UUID = "99e27d2b-55ef-bb89-0aa3-41e94acb330c"
IDENT = f"VSSADMIN DELETE ALL VOLUME SHADOW COPIES_GCHRONICLE_DE_{UUID.upper()}__GCTI_FINDING"
UDM = {"metadata": {"eventType": "PROCESS_LAUNCH", "logType": "WINDOWS_SYSMON",
                    "eventTimestamp": "2026-12-31T08:57:46.023Z"},
       "principal": {"hostname": "cym-hq-dc01"}, "target": {"process": {"file": {"fullPath": "vssadmin.exe"}}}}
SIEM_ALERT = {"id": f"de_{UUID}", "collectionElements": [
    {"label": "e", "references": [{"id": "ref1", "event": UDM}, {"id": "ref2", "entity": {"x": 1}}]},
    {"label": "e2", "references": [{"id": "ref3", "event": {"metadata": {"eventType": "USER_LOGIN"}}}]},
]}


class FakeAdapter:
    def __init__(self, identifier: str = IDENT, siem: Optional[Dict[str, Any]] = None,
                 error: Optional[Exception] = None) -> None:
        self.identifier, self.siem, self.error = identifier, siem or SIEM_ALERT, error
        self.calls: List[tuple] = []

    def get_case_alert(self, name):
        self.calls.append(("alert", name))
        return {"name": ALERT_NAME, "identifier": self.identifier, "displayName": "VSSADMIN", "eventCount": 1}

    def list_alert_entities(self, name):
        self.calls.append(("entities", name))
        return [{"identifier": "CYM-HQ-DC01", "entityType": "HOSTNAME"}]

    def get_siem_alert(self, alert_id):
        self.calls.append(("siem", alert_id))
        if self.error:
            raise self.error
        return self.siem


class Workflow(unittest.TestCase):
    def test_events_on_by_default(self) -> None:
        ad = FakeAdapter()
        inv = InvestigateAlertWorkflow(ad).execute(ALERT_NAME)
        self.assertEqual(inv.siem_alert_id, f"de_{UUID}")
        self.assertIsNone(inv.events_error)
        self.assertEqual([(e["label"], e["id"]) for e in inv.associated_events], [("e", "ref1"), ("e2", "ref3")])
        self.assertEqual(inv.associated_events[0]["event"], UDM)
        self.assertIn(("siem", f"de_{UUID}"), ad.calls)
        self.assertEqual(inv.provenance["event_count_fetched"], 2)
        self.assertEqual(len(inv.entities), 1)

    def test_include_events_false_makes_no_siem_call(self) -> None:
        ad = FakeAdapter()
        inv = InvestigateAlertWorkflow(ad).execute(ALERT_NAME, include_events=False)
        self.assertEqual((inv.associated_events, inv.siem_alert_id, inv.events_error), ([], None, None))
        self.assertNotIn("siem", [c[0] for c in ad.calls])
        self.assertNotIn("events_source", inv.provenance)

    def test_non_detection_alert_reports_why(self) -> None:
        ad = FakeAdapter(identifier="PHISHING_EML_94EB0344-B252-430F-A522-D9CCE566D48B")
        inv = InvestigateAlertWorkflow(ad).execute(ALERT_NAME)
        self.assertEqual(inv.associated_events, [])
        self.assertIn("no SIEM detection ID", inv.events_error or "")
        self.assertNotIn("siem", [c[0] for c in ad.calls])

    def test_siem_failure_is_reported_and_alert_still_returned(self) -> None:
        ad = FakeAdapter(error=RuntimeError("HTTP 403"))
        inv = InvestigateAlertWorkflow(ad).execute(ALERT_NAME)
        self.assertIsInstance(inv, AlertInvestigation)
        self.assertEqual((inv.display_name, inv.associated_events, inv.siem_alert_id), ("VSSADMIN", [], f"de_{UUID}"))
        self.assertIn("HTTP 403", inv.events_error or "")

    def test_alert_without_elements(self) -> None:
        inv = InvestigateAlertWorkflow(FakeAdapter(siem={"id": "x"})).execute(ALERT_NAME)
        self.assertEqual((inv.associated_events, inv.events_error), ([], None))


class AdapterRequest(unittest.TestCase):
    def _adapter(self, response: Any) -> GoogleSecOpsAdapter:
        ad = GoogleSecOpsAdapter.__new__(GoogleSecOpsAdapter)
        ad.project_number, ad.location, ad.customer_id = "123", "us", "cust"
        ad._request = MagicMock(return_value=response)
        return ad

    def test_path_params_and_unwrap(self) -> None:
        ad = self._adapter({"alert": SIEM_ALERT})
        self.assertEqual(ad.get_siem_alert(f"de_{UUID}"), SIEM_ALERT)
        self.assertEqual(ad._request.call_args.args, ("GET", f"/v1alpha/{INST}/legacy:legacyGetAlert"))
        self.assertEqual(ad._request.call_args.kwargs["params"], {"alertId": f"de_{UUID}"})

    def test_missing_alert_and_bad_id_raise(self) -> None:
        with self.assertRaises(ValueError):
            self._adapter({}).get_siem_alert(f"de_{UUID}")
        with self.assertRaises(ValueError):
            self._adapter({"alert": {}}).get_siem_alert("../x")


def _engine():
    from secops_engine_sdk import SecOpsEngine
    from secops_engine_sdk.engine.registry import WorkflowRegistry

    return SecOpsEngine(adapter=object(), custom_registry=WorkflowRegistry())


class Facade(unittest.TestCase):
    def test_forwards_include_events(self) -> None:
        engine = _engine()
        rec = MagicMock()
        engine._wf_cache["_investigate_alert_wf"] = rec
        engine.investigate_alert(ALERT_NAME)
        self.assertTrue(rec.execute.call_args.kwargs["include_events"])
        engine.investigate_alert(ALERT_NAME, include_events=False)
        self.assertFalse(rec.execute.call_args.kwargs["include_events"])

    def test_capability_description_matches_behaviour(self) -> None:
        cap = _engine().registry.get("alert.investigate")
        self.assertIn("UDM events", cap.description)
        self.assertNotIn("raw log attachments", cap.description)


class Cli(unittest.TestCase):
    def _run(self, argv: List[str], inv: AlertInvestigation):
        from secops_engine_sdk.clients.cli.commands import cases as cli

        parser = argparse.ArgumentParser()
        cli.add_alert_parser(parser.add_subparsers(dest="command"))
        args = parser.parse_args(argv)
        engine = MagicMock()
        engine.investigate_alert.return_value = inv
        out, err = io.StringIO(), io.StringIO()
        with patch.object(cli, "make_engine", return_value=engine), redirect_stdout(out), redirect_stderr(err):
            cli.run_alert_cli(args)
        return out.getvalue(), err.getvalue(), engine.investigate_alert

    @staticmethod
    def _inv(**kw: Any) -> AlertInvestigation:
        return AlertInvestigation(alert_name=ALERT_NAME, case_id="28695", display_name="VSSADMIN", priority="P",
                                  status="OPEN", rule_name=None, rule_id=None, risk_score=None, detection_time=None,
                                  product=None, vendor=None, event_count=1, **kw)

    def test_show_prints_events(self) -> None:
        inv = self._inv(associated_events=[{"label": "e", "id": "ref1", "event": UDM}], siem_alert_id=f"de_{UUID}")
        text, _, m = self._run(["alert", "show", ALERT_NAME], inv)
        self.assertEqual(m.call_args.kwargs, {"include_events": True})
        self.assertIn("UDM EVENTS (1)", text)
        self.assertIn("PROCESS_LAUNCH WINDOWS_SYSMON label=e principal=cym-hq-dc01", text)

    def test_show_reports_event_error_and_no_events_flag(self) -> None:
        _, err, _ = self._run(["alert", "show", ALERT_NAME], self._inv(events_error="Fetching SIEM alert failed"))
        self.assertIn("Fetching SIEM alert failed", err)
        text, _, m = self._run(["alert", "show", ALERT_NAME, "--no-events"], self._inv())
        self.assertEqual(m.call_args.kwargs, {"include_events": False})
        self.assertNotIn("UDM EVENTS", text)


class ParityDoc(unittest.TestCase):
    def test_connector_event_tools_recorded_as_not_added(self) -> None:
        doc = (pathlib.Path(__file__).resolve().parents[1] / "docs" / "MCP_PARITY.md").read_text()
        row = next(line for line in doc.splitlines() if "`list_connector_events`" in line)
        self.assertIn("`get_connector_event`", row)
        self.assertIn("alert.investigate", row)


if __name__ == "__main__":
    unittest.main()
