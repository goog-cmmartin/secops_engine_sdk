"""Case close/reopen (case.close, case.reopen) and case alert closing (case_alert.update).

The fake models behaviour verified live 2026-12-31: close sets CLOSED, closes open alerts
(status CLOSE) and reassigns the case to the caller; reopen sets OPENED and alerts OPEN but
keeps the assignee; alert status CLOSED is an invalid value; CLOSE needs closureDetails;
the last open alert cannot be closed on its own."""

import argparse
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

from secops_engine_sdk.adapters import GoogleSecOpsAdapter
from secops_engine_sdk.engine.domain import CaseClosureResult, CaseStatusSnapshot
from secops_engine_sdk.engine.workflows.case_actions import UpdateCaseAlertWorkflow
from secops_engine_sdk.engine.workflows.case_closure import (
    CaseClosureWorkflow,
    normalize_case_ids,
    resolve_close_definition,
)

DEFS = [{"closeReason": "NOT_MALICIOUS", "rootCause": "Lab test"},
        {"closeReason": "NOT_MALICIOUS", "rootCause": "Penetration test"},
        {"closeReason": "MALICIOUS", "rootCause": "Other"}]
DEFS_PAGE2 = [{"closeReason": "MAINTENANCE", "rootCause": "Rule under construction"}]


class FakeAdapter:
    project_id, location, customer_id = "p", "us", "c"

    def __init__(self) -> None:
        self.cases: Dict[str, Dict[str, Any]] = {
            "1": {"status": "OPENED", "stage": "Analysis", "assignee": "@Tier1", "workflowStatus": "PENDING_FOR_USER"},
            "2": {"status": "CLOSED", "stage": "Close", "assignee": "u1", "workflowStatus": "TERMINATED"},
            "3": {"status": "OPENED", "stage": "Triage", "assignee": "@Tier2", "workflowStatus": "PENDING_IN_QUEUE"},
        }
        self.alerts: Dict[str, List[Dict[str, Any]]] = {
            "1": [{"name": "cases/1/caseAlerts/11", "status": "OPEN"}],
            "2": [{"name": "cases/2/caseAlerts/21", "status": "CLOSE"}],
            "3": [{"name": "cases/3/caseAlerts/31", "status": "OPEN"}, {"name": "cases/3/caseAlerts/32", "status": "OPEN"}],
        }
        self.calls: List[tuple] = []

    def list_case_close_definitions(self, page_size=1000, page_token=None):
        self.calls.append(("defs", page_token))
        return {"caseCloseDefinitions": DEFS, "nextPageToken": "p2"} if page_token is None else \
            {"caseCloseDefinitions": DEFS_PAGE2}

    def get_case(self, cid):
        if cid not in self.cases:
            raise RuntimeError(f"Case '{cid}' not found")
        return dict(self.cases[cid], name=f"cases/{cid}")

    def list_case_alerts(self, cid):
        return [dict(a) for a in self.alerts[cid]]

    def bulk_close_cases(self, ids, reason, root, comment):
        self.calls.append(("close", ids, reason, root, comment))
        for i in ids:
            self.cases[str(i)].update(status="CLOSED", assignee="caller", workflowStatus="TERMINATED")
            for a in self.alerts[str(i)]:
                a["status"] = "CLOSE"
        return {}

    def bulk_reopen_cases(self, ids, comment):
        self.calls.append(("reopen", ids, comment))
        for i in ids:
            self.cases[str(i)].update(status="OPENED", workflowStatus="PENDING_IN_QUEUE")
            for a in self.alerts[str(i)]:
                a["status"] = "OPEN"
        return {}

    def update_case_alert(self, case_id, alert_id, updates, update_mask=None):
        self.calls.append(("alert", case_id, alert_id, updates, update_mask))
        status = updates.get("status")
        if status not in (None, "OPEN", "CLOSE"):
            raise RuntimeError(f"Google SecOps API Error [400]: Invalid value at 'case_alert.status', \"{status}\"")
        if status == "CLOSE":
            if not updates.get("closureDetails"):
                raise RuntimeError("Google SecOps API Error [400]: Closure details cannot be empty when closing alert.")
            open_alerts = [a for a in self.alerts[case_id] if a["status"] == "OPEN"]
            if len(open_alerts) <= 1:
                raise RuntimeError("Google SecOps API Error [400]: Invalid request to close alert: "
                                   "Cannot move the last alert in case.")
        return {"name": f"cases/{case_id}/caseAlerts/{alert_id}", "status": status}


class Helpers(unittest.TestCase):
    def test_normalize_case_ids(self) -> None:
        self.assertEqual(normalize_case_ids("28701"), ["28701"])
        self.assertEqual(normalize_case_ids([1, "2", "cases/3", 1]), ["1", "2", "3"])
        for bad in ([], None, ["abc"], ["1", "x2"]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                normalize_case_ids(bad)

    def test_resolve_close_definition(self) -> None:
        ad = FakeAdapter()
        self.assertEqual(resolve_close_definition(ad, "not_malicious", "  lab TEST "), ("NOT_MALICIOUS", "Lab test"))
        self.assertEqual(resolve_close_definition(ad, "MAINTENANCE", "rule under construction"),
                         ("MAINTENANCE", "Rule under construction"))  # second page
        with self.assertRaises(ValueError) as ctx:
            resolve_close_definition(ad, "NOT_MALICIOUS", "Duplicate")
        self.assertIn("'Lab test'", str(ctx.exception))
        self.assertIn("'Penetration test'", str(ctx.exception))
        for reason, root in (("DUPLICATE", "Other"), ("", "Other"), ("MALICIOUS", ""), ("MALICIOUS", None)):
            with self.subTest(reason=reason, root=root), self.assertRaises(ValueError):
                resolve_close_definition(ad, reason, root)  # type: ignore[arg-type]


class CloseWorkflow(unittest.TestCase):
    def test_close_skips_closed_and_reads_back(self) -> None:
        ad = FakeAdapter()
        res = CaseClosureWorkflow(ad).close(["1", "2", "3"], "not_malicious", "lab test", "done")
        self.assertIsInstance(res, CaseClosureResult)
        self.assertEqual((res.changed_case_ids, res.skipped), (["1", "3"], {"2": "already CLOSED"}))
        self.assertIn(("close", [1, 3], "NOT_MALICIOUS", "Lab test", "done"), ad.calls)
        by_id = {c.case_id: c for c in res.cases}
        self.assertEqual(by_id["1"].status, "CLOSED")
        self.assertEqual(by_id["3"].alert_status_counts, {"CLOSE": 2})
        self.assertTrue(any("assignee changed from @Tier1 to caller" in w for w in res.warnings))

    def test_all_closed_makes_no_call(self) -> None:
        ad = FakeAdapter()
        res = CaseClosureWorkflow(ad).close("2", "MALICIOUS", "Other", "dup")
        self.assertEqual((res.changed_case_ids, list(res.skipped)), ([], ["2"]))
        self.assertFalse([c for c in ad.calls if c[0] == "close"])

    def test_required_fields_and_validation_happen_before_any_write(self) -> None:
        ad = FakeAdapter()
        wf = CaseClosureWorkflow(ad)
        for kwargs in ({"comment": ""}, {"comment": None}, {"root_cause": "Duplicate"}, {"reason": "BENIGN"}):
            args = {"case_ids": ["1"], "reason": "NOT_MALICIOUS", "root_cause": "Lab test", "comment": "c", **kwargs}
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                wf.close(**args)
        self.assertFalse([c for c in ad.calls if c[0] == "close"])

    def test_confirm_needed_above_threshold(self) -> None:
        ad = FakeAdapter()
        for i in range(4, 15):
            ad.cases[str(i)] = {"status": "OPENED", "assignee": "a"}
            ad.alerts[str(i)] = []
        ids = ["1", "3"] + [str(i) for i in range(4, 15)]
        with self.assertRaises(ValueError) as ctx:
            CaseClosureWorkflow(ad).close(ids, "NOT_MALICIOUS", "Lab test", "c")
        self.assertIn("confirm=True", str(ctx.exception))
        res = CaseClosureWorkflow(ad).close(ids, "NOT_MALICIOUS", "Lab test", "c", confirm=True)
        self.assertEqual(len(res.changed_case_ids), 13)

    def test_unknown_case_raises_before_write(self) -> None:
        ad = FakeAdapter()
        with self.assertRaises(RuntimeError):
            CaseClosureWorkflow(ad).close(["1", "999"], "NOT_MALICIOUS", "Lab test", "c")
        self.assertFalse([c for c in ad.calls if c[0] == "close"])

    def test_readback_mismatch_warns(self) -> None:
        ad = FakeAdapter()
        ad.bulk_close_cases = lambda *a, **k: {}  # type: ignore[method-assign]
        res = CaseClosureWorkflow(ad).close("1", "NOT_MALICIOUS", "Lab test", "c")
        self.assertTrue(any("reads back as OPENED, expected CLOSED" in w for w in res.warnings))


class ReopenWorkflow(unittest.TestCase):
    def test_reopen(self) -> None:
        ad = FakeAdapter()
        res = CaseClosureWorkflow(ad).reopen(["2", "1"], "reopen")
        self.assertEqual((res.changed_case_ids, res.skipped), (["2"], {"1": "not CLOSED (OPENED)"}))
        self.assertIn(("reopen", [2], "reopen"), ad.calls)
        snap = {c.case_id: c for c in res.cases}["2"]
        self.assertEqual((snap.status, snap.assignee, snap.alert_status_counts), ("OPENED", "u1", {"OPEN": 1}))
        with self.assertRaises(ValueError):
            CaseClosureWorkflow(ad).reopen("2", "  ")

    def test_round_trip_keeps_closer_as_assignee(self) -> None:
        ad = FakeAdapter()
        wf = CaseClosureWorkflow(ad)
        wf.close("1", "NOT_MALICIOUS", "Lab test", "test")
        res = wf.reopen("1", "undo")
        self.assertEqual((res.cases[0].status, res.cases[0].assignee), ("OPENED", "caller"))

    def test_to_dict_json_safe(self) -> None:
        res = CaseClosureWorkflow(FakeAdapter()).close("1", "NOT_MALICIOUS", "Lab test", "c")
        data = json.loads(json.dumps(res.to_dict()))
        self.assertEqual((data["action"], data["cases"][0]["status"]), ("close", "CLOSED"))


class AlertClose(unittest.TestCase):
    def test_closed_alias_sends_close_with_details(self) -> None:
        ad = FakeAdapter()
        res = UpdateCaseAlertWorkflow(ad).execute("3", "31", status="closed", close_reason="NOT_MALICIOUS",
                                                  root_cause="penetration test", comment="pen test")
        call = [c for c in ad.calls if c[0] == "alert"][-1]
        self.assertEqual(call[3], {"status": "CLOSE", "closureDetails": {
            "reason": "NOT_MALICIOUS", "rootCause": "Penetration test", "comment": "pen test"}})
        self.assertEqual(call[4], "status,closure_details")
        self.assertEqual(res.status, "CLOSE")

    def test_close_requires_details_before_any_call(self) -> None:
        ad = FakeAdapter()
        wf = UpdateCaseAlertWorkflow(ad)
        for kwargs in ({}, {"close_reason": "NOT_MALICIOUS", "root_cause": "Lab test"},
                       {"close_reason": "NOT_MALICIOUS", "root_cause": "Duplicate", "comment": "c"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                wf.execute("3", "31", status="CLOSE", **kwargs)
        self.assertFalse([c for c in ad.calls if c[0] == "alert"])

    def test_last_open_alert_points_to_close_case(self) -> None:
        ad = FakeAdapter()
        with self.assertRaises(ValueError) as ctx:
            UpdateCaseAlertWorkflow(ad).execute("1", "11", status="CLOSE", close_reason="NOT_MALICIOUS",
                                                root_cause="Lab test", comment="c")
        self.assertIn("last open alert", str(ctx.exception))
        self.assertIn("close_case('1'", str(ctx.exception))

    def test_closure_fields_without_close_rejected(self) -> None:
        with self.assertRaises(ValueError):
            UpdateCaseAlertWorkflow(FakeAdapter()).execute("3", "31", priority="HIGH", comment="x")

    def test_open_and_priority_unchanged(self) -> None:
        ad = FakeAdapter()
        UpdateCaseAlertWorkflow(ad).execute("3", "32", status="opened")
        UpdateCaseAlertWorkflow(ad).execute("3", "31", priority="HIGH")
        calls = [c for c in ad.calls if c[0] == "alert"]
        self.assertEqual((calls[0][3], calls[0][4]), ({"status": "OPEN"}, "status"))
        self.assertEqual(calls[1][4], "priority")

    def test_other_errors_pass_through(self) -> None:
        ad = FakeAdapter()
        ad.update_case_alert = MagicMock(side_effect=RuntimeError("HTTP 403"))  # type: ignore[method-assign]
        with self.assertRaises(RuntimeError):
            UpdateCaseAlertWorkflow(ad).execute("3", "31", status="CLOSE", close_reason="MALICIOUS",
                                                root_cause="Other", comment="c")


class AdapterRequests(unittest.TestCase):
    def test_paths_and_bodies(self) -> None:
        ad = GoogleSecOpsAdapter.__new__(GoogleSecOpsAdapter)
        ad.project_id, ad.location, ad.customer_id = "p", "us", "c"
        ad._request = MagicMock(return_value={})
        base = "/v1alpha/projects/p/locations/us/instances/c/cases"
        self.assertEqual(ad.bulk_close_cases(["28701"], "NOT_MALICIOUS", "Lab test", "c"), {})
        self.assertEqual(ad._request.call_args.args, ("POST", f"{base}:executeBulkClose"))
        self.assertEqual(ad._request.call_args.kwargs["body"], {"casesIds": [28701], "closeReason": "NOT_MALICIOUS",
                                                                "rootCause": "Lab test", "closeComment": "c"})
        ad.bulk_reopen_cases([1, 2], "r")
        self.assertEqual(ad._request.call_args.args, ("POST", f"{base}:executeBulkReopen"))
        self.assertEqual(ad._request.call_args.kwargs["body"], {"casesIds": [1, 2], "reopenComment": "r"})


def _engine():
    from secops_engine_sdk import SecOpsEngine
    from secops_engine_sdk.engine.registry import WorkflowRegistry

    return SecOpsEngine(adapter=object(), custom_registry=WorkflowRegistry())


class Capabilities(unittest.TestCase):
    def test_metadata_and_agent_exclusion(self) -> None:
        engine = _engine()
        for cap_id, mcp in (("case.close", "execute_bulk_close_case"), ("case.reopen", "reopen_cases")):
            cap = engine.registry.get(cap_id)
            with self.subTest(cap_id=cap_id):
                self.assertEqual((cap.kind, cap.mcp_tool_name), ("primitive", mcp))
                self.assertTrue(cap.side_effects)
        from secops_engine_sdk.engine.agent_tools import build_registry_toolset

        names = {getattr(t, "__name__", "") for t in build_registry_toolset(engine)}
        self.assertFalse(names & {"close_cases", "reopen_cases", "close_case"})

    def test_facade_forwards(self) -> None:
        engine = _engine()
        rec = MagicMock()
        engine._wf_cache["_case_closure_wf"] = rec
        engine.close_case(28701, "NOT_MALICIOUS", "Lab test", "c")
        self.assertEqual(rec.close.call_args.kwargs, {"case_ids": [28701], "reason": "NOT_MALICIOUS",
                                                      "root_cause": "Lab test", "comment": "c", "confirm": False})
        engine.reopen_cases(["1"], "r", confirm=True)
        self.assertEqual(rec.reopen.call_args.kwargs, {"case_ids": ["1"], "comment": "r", "confirm": True})
        alert_rec = MagicMock()
        engine._wf_cache["_update_case_alert_wf"] = alert_rec
        engine.update_case_alert("3", "31", status="CLOSE", close_reason="MALICIOUS", root_cause="Other", comment="c")
        kw = alert_rec.execute.call_args.kwargs
        self.assertEqual((kw["close_reason"], kw["root_cause"], kw["comment"]), ("MALICIOUS", "Other", "c"))


class Cli(unittest.TestCase):
    def _run(self, argv: List[str], method: str, result: Any = None, error: Optional[Exception] = None):
        from secops_engine_sdk.clients.cli.commands import cases as cli

        parser = argparse.ArgumentParser()
        cli.add_case_parser(parser.add_subparsers(dest="command"))
        args = parser.parse_args(argv)
        engine = MagicMock()
        getattr(engine, method).return_value = result
        if error:
            getattr(engine, method).side_effect = error
        out, err = io.StringIO(), io.StringIO()
        with patch.object(cli, "make_engine", return_value=engine), redirect_stdout(out), redirect_stderr(err):
            cli.run_case_cli(args)
        return out.getvalue(), err.getvalue(), getattr(engine, method)

    def test_close(self) -> None:
        res = CaseClosureResult(action="close", requested_case_ids=["1", "2"], changed_case_ids=["1"],
                                skipped={"2": "already CLOSED"}, close_reason="NOT_MALICIOUS", root_cause="Lab test",
                                cases=[CaseStatusSnapshot(case_id="1", status="CLOSED", assignee="caller",
                                                          alert_status_counts={"CLOSE": 1})],
                                warnings=["Case 1 assignee changed"])
        text, err, m = self._run(["case", "close", "1", "2", "--reason", "not_malicious", "--root-cause", "Lab test",
                                  "--comment", "done"], "close_cases", res)
        self.assertEqual(m.call_args.args, (["1", "2"],))
        self.assertEqual(m.call_args.kwargs, {"reason": "not_malicious", "root_cause": "Lab test",
                                              "comment": "done", "confirm": False})
        self.assertIn("Closed: 1", text)
        self.assertIn("Skipped 2: already CLOSED", text)
        self.assertIn("case 1: CLOSED | assignee caller | alerts CLOSE=1", text)
        self.assertIn("assignee changed", err)

    def test_close_requires_fields(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            self._run(["case", "close", "1", "--reason", "MALICIOUS", "--root-cause", "Other"], "close_cases")
        self.assertEqual(ctx.exception.code, 2)

    def test_reopen_json_and_error_exit(self) -> None:
        res = CaseClosureResult(action="reopen", requested_case_ids=["1"], changed_case_ids=["1"], comment="r")
        text, _, m = self._run(["case", "reopen", "1", "--comment", "r", "--yes", "--json"], "reopen_cases", res)
        self.assertEqual(m.call_args.kwargs, {"comment": "r", "confirm": True})
        self.assertEqual(json.loads(text)["action"], "reopen")
        with self.assertRaises(SystemExit) as ctx:
            self._run(["case", "close", "1", "--reason", "X", "--root-cause", "Y", "--comment", "c"], "close_cases",
                      error=ValueError("reason must be one of"))
        self.assertEqual(ctx.exception.code, 1)

    def test_alert_close(self) -> None:
        from secops_engine_sdk.engine.domain import CaseAlertUpdateResult

        res = CaseAlertUpdateResult(alert_name="n", case_id="3", alert_id="31", status="CLOSE")
        text, _, m = self._run(["case", "alert-close", "3", "31", "--reason", "MALICIOUS", "--root-cause", "Other",
                                "--comment", "c"], "update_case_alert", res)
        self.assertEqual(m.call_args.kwargs["status"], "CLOSE")
        self.assertIn("Alert 31 in case 3: CLOSE", text)


if __name__ == "__main__":
    unittest.main()
