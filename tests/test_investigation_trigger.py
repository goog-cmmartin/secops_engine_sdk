"""Triage Agent trigger (investigation.trigger): SIEM alert ID resolution from de_ IDs and SOAR
identifiers, the running-investigation guard, re-investigation warnings, optional polling with
timeout, the adapter request, capability metadata and the `secops alert triage` CLI verb.
The fake models behaviour verified live 2026-12-31 (PENDING -> IN_PROGRESS -> COMPLETED_SUCCESS)."""

import argparse
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

from secops_engine_sdk.adapters import GoogleSecOpsAdapter
from secops_engine_sdk.engine.domain import TinaInvestigation, TinaTriggerResult
from secops_engine_sdk.engine.workflows.tina_investigation import (
    TriggerTinaInvestigationWorkflow,
    resolve_siem_alert_id,
)

INST = "projects/123/locations/us/instances/cust"
UUID = "a11352ff-061e-1aec-eb5d-bf58ac570627"
DE_ID = f"de_{UUID}"
SOAR_ID = f"SDL_C_SOME_RULE_DE_{UUID.upper()}__RULE_DETECTION"


def _inv(inv_id: str, status: str, verdict: Optional[str] = None, end: Optional[str] = None) -> Dict[str, Any]:
    body: Dict[str, Any] = {"name": f"{INST}/investigations/{inv_id}", "status": status, "triggerType": "AGENT_MANUAL"}
    if verdict:
        body["verdict"], body["confidence"] = verdict, "HIGH_CONFIDENCE"
    if end:
        body["timeRange"] = {"startTime": "2026-12-12T10:00:00Z", "endTime": end}
    return body


class FakeAdapter:
    def __init__(self, latest: Optional[Dict[str, Any]] = None, statuses: Optional[List[str]] = None,
                 poll_error: Optional[Exception] = None) -> None:
        self.latest = latest
        self.statuses = list(statuses or [])
        self.poll_error = poll_error
        self.calls: List[tuple] = []

    def get_alert_latest_investigation(self, alert_id):
        self.calls.append(("latest", alert_id))
        return self.latest

    def trigger_investigation(self, alert_id):
        self.calls.append(("trigger", alert_id))
        return _inv("new1", "STATUS_PENDING")

    def get_investigation(self, inv_id):
        self.calls.append(("get", inv_id))
        if self.poll_error:
            raise self.poll_error
        status = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
        verdict = "FALSE_POSITIVE" if status == "STATUS_COMPLETED_SUCCESS" else None
        return _inv(inv_id, status, verdict)


class Clock:
    def __init__(self) -> None:
        self.t = 0.0
        self.sleeps: List[float] = []

    def now(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.sleeps.append(s)
        self.t += s


def _wf(ad: FakeAdapter, clock: Optional[Clock] = None) -> TriggerTinaInvestigationWorkflow:
    clock = clock or Clock()
    return TriggerTinaInvestigationWorkflow(ad, sleep=clock.sleep, clock=clock.now)


class ResolveAlertId(unittest.TestCase):
    def test_accepted_forms(self) -> None:
        for value in (DE_ID, DE_ID.upper().replace("DE_", "de_"), f"  {DE_ID} ", SOAR_ID,
                      SimpleNamespace(identifier=SOAR_ID), f"X_DE_{UUID.upper()}"):
            with self.subTest(value=value):
                self.assertEqual(resolve_siem_alert_id(value), DE_ID)

    def test_rejected_forms(self) -> None:
        for value in ("", "   ", None, 432821, "de_not-a-uuid", "SDL_C_RULE__RULE_DETECTION",
                      f"{INST}/cases/1/caseAlerts/2", SimpleNamespace(identifier=None)):
            with self.subTest(value=value), self.assertRaises(ValueError):
                resolve_siem_alert_id(value)


class TriggerWorkflow(unittest.TestCase):
    def test_refuses_while_running_without_triggering(self) -> None:
        for status in ("STATUS_PENDING", "STATUS_IN_PROGRESS"):
            ad = FakeAdapter(latest=_inv("old1", status))
            with self.subTest(status=status):
                with self.assertRaises(ValueError) as ctx:
                    _wf(ad).execute(SOAR_ID)
                self.assertIn("old1", str(ctx.exception))
                self.assertNotIn(("trigger", DE_ID), ad.calls)

    def test_first_investigation_no_wait(self) -> None:
        ad = FakeAdapter(latest=None)
        res = _wf(ad).execute(DE_ID)
        self.assertIsInstance(res, TinaTriggerResult)
        self.assertEqual((res.alert_id, res.investigation.id, res.investigation.status), (DE_ID, "new1", "STATUS_PENDING"))
        self.assertEqual((res.waited, res.timed_out, res.warnings, res.previous_investigation_id), (False, False, [], None))
        self.assertEqual(ad.calls, [("latest", DE_ID), ("trigger", DE_ID)])

    def test_reinvestigation_warns_and_records_previous(self) -> None:
        ad = FakeAdapter(latest=_inv("old1", "STATUS_COMPLETED_SUCCESS", "FALSE_POSITIVE", "2026-12-12T10:01:00Z"))
        res = _wf(ad).execute(SimpleNamespace(identifier=SOAR_ID))
        self.assertEqual((res.previous_investigation_id, res.previous_verdict), ("old1", "FALSE_POSITIVE"))
        self.assertEqual(res.previous_end_time.isoformat()[:19], "2026-12-12T10:01:00")
        self.assertEqual(len(res.warnings), 1)
        self.assertIn("old1", res.warnings[0])
        self.assertIn(("trigger", DE_ID), ad.calls)

    def test_wait_polls_until_complete(self) -> None:
        clock = Clock()
        ad = FakeAdapter(statuses=["STATUS_PENDING", "STATUS_IN_PROGRESS", "STATUS_COMPLETED_SUCCESS"])
        res = _wf(ad, clock).execute(DE_ID, wait=True, timeout_s=900, poll_s=10)
        self.assertEqual((res.investigation.status, res.investigation.verdict), ("STATUS_COMPLETED_SUCCESS", "FALSE_POSITIVE"))
        self.assertEqual((res.waited, res.timed_out, res.warnings), (True, False, []))
        self.assertEqual(clock.sleeps, [10, 10])
        self.assertEqual([c for c in ad.calls if c[0] == "get"], [("get", "new1")] * 3)

    def test_wait_timeout(self) -> None:
        clock = Clock()
        ad = FakeAdapter(statuses=["STATUS_IN_PROGRESS"])
        res = _wf(ad, clock).execute(DE_ID, wait=True, timeout_s=25, poll_s=10)
        self.assertTrue(res.timed_out)
        self.assertEqual(res.investigation.status, "STATUS_IN_PROGRESS")
        self.assertIn("new1", res.warnings[-1])
        self.assertEqual(clock.sleeps, [10, 10, 10])

    def test_non_success_final_status_warns(self) -> None:
        ad = FakeAdapter(statuses=["STATUS_FAILED"])
        res = _wf(ad).execute(DE_ID, wait=True)
        self.assertFalse(res.timed_out)
        self.assertIn("STATUS_FAILED", res.warnings[-1])

    def test_polling_error_keeps_investigation_id(self) -> None:
        ad = FakeAdapter(poll_error=ValueError("HTTP 503"))
        with self.assertRaises(RuntimeError) as ctx:
            _wf(ad).execute(DE_ID, wait=True)
        self.assertIn("new1", str(ctx.exception))
        self.assertIn("HTTP 503", str(ctx.exception))

    def test_trigger_without_name_raises(self) -> None:
        ad = FakeAdapter()
        ad.trigger_investigation = lambda alert_id: {"status": "STATUS_PENDING"}  # type: ignore[method-assign]
        with self.assertRaises(RuntimeError):
            _wf(ad).execute(DE_ID)

    def test_to_dict_is_json_safe(self) -> None:
        ad = FakeAdapter(latest=_inv("old1", "STATUS_COMPLETED_SUCCESS", "TRUE_POSITIVE", "2026-12-12T10:01:00Z"))
        data = json.loads(json.dumps(_wf(ad).execute(DE_ID).to_dict()))
        self.assertEqual((data["investigation"]["id"], data["previous_verdict"]), ("new1", "TRUE_POSITIVE"))
        self.assertNotIn("raw", data["investigation"])


class AdapterRequest(unittest.TestCase):
    def test_path_and_body(self) -> None:
        ad = GoogleSecOpsAdapter.__new__(GoogleSecOpsAdapter)
        ad.project_number, ad.location, ad.customer_id = "123", "us", "cust"
        ad._request = MagicMock(return_value=_inv("new1", "STATUS_PENDING"))
        out = ad.trigger_investigation(DE_ID)
        self.assertEqual(ad._request.call_args.args, ("POST", f"/v1alpha/{INST}/investigations:trigger"))
        self.assertEqual(ad._request.call_args.kwargs["body"], {"alertId": DE_ID})
        self.assertEqual(out["status"], "STATUS_PENDING")
        with self.assertRaises(ValueError):
            ad.trigger_investigation("../x")


def _engine():
    from secops_engine_sdk import SecOpsEngine
    from secops_engine_sdk.engine.registry import WorkflowRegistry

    return SecOpsEngine(adapter=object(), custom_registry=WorkflowRegistry())


class Capability(unittest.TestCase):
    def test_metadata_and_agent_exclusion(self) -> None:
        engine = _engine()
        cap = engine.registry.get("investigation.trigger")
        self.assertEqual((cap.kind, cap.mcp_tool_name, cap.category), ("primitive", "trigger_investigation", "investigation"))
        self.assertEqual(cap.side_effects, ["trigger_investigation"])
        from secops_engine_sdk.engine.agent_tools import build_registry_toolset

        names = {getattr(t, "__name__", "") for t in build_registry_toolset(engine)}
        self.assertNotIn("trigger_investigation", names)

    def test_facade_forwards(self) -> None:
        engine = _engine()
        rec = MagicMock()
        engine._wf_cache["_trigger_tina_investigation_wf"] = rec
        engine.trigger_investigation(SOAR_ID, wait=True, timeout_s=60)
        self.assertEqual(rec.execute.call_args.kwargs, {"alert": SOAR_ID, "wait": True, "timeout_s": 60})


class Cli(unittest.TestCase):
    def _run(self, argv: List[str], result: Any = None, error: Optional[Exception] = None):
        from secops_engine_sdk.clients.cli.commands import cases as cli

        parser = argparse.ArgumentParser()
        cli.add_alert_parser(parser.add_subparsers(dest="command"))
        args = parser.parse_args(argv)
        engine = MagicMock()
        if error:
            engine.trigger_investigation.side_effect = error
        else:
            engine.trigger_investigation.return_value = result
        out, err = io.StringIO(), io.StringIO()
        with patch.object(cli, "make_engine", return_value=engine), redirect_stdout(out), redirect_stderr(err):
            cli.run_alert_cli(args)
        return out.getvalue(), err.getvalue(), engine.trigger_investigation

    @staticmethod
    def _result(**kw: Any) -> TinaTriggerResult:
        inv = TinaInvestigation(name=f"{INST}/investigations/new1", id="new1", display_name="",
                                status=kw.pop("status", "STATUS_PENDING"), verdict=kw.pop("verdict", None))
        return TinaTriggerResult(alert_id=DE_ID, investigation=inv, **kw)

    def test_default_args_and_text_output(self) -> None:
        res = self._result(previous_investigation_id="old1", previous_verdict="FALSE_POSITIVE",
                           warnings=["Re-investigating: previous investigation old1"])
        text, err, m = self._run(["alert", "triage", SOAR_ID], res)
        self.assertEqual(m.call_args.args, (SOAR_ID,))
        self.assertEqual(m.call_args.kwargs, {"wait": False, "timeout_s": 900.0})
        self.assertIn("Investigation : new1", text)
        self.assertIn("Previous      : old1 (FALSE_POSITIVE)", text)
        self.assertIn("secops tina get new1", text)
        self.assertIn("Re-investigating", err)

    def test_wait_json(self) -> None:
        res = self._result(status="STATUS_COMPLETED_SUCCESS", verdict="FALSE_POSITIVE", waited=True)
        text, _, m = self._run(["alert", "triage", DE_ID, "--wait", "--timeout", "120", "--json"], res)
        self.assertEqual(m.call_args.kwargs, {"wait": True, "timeout_s": 120.0})
        self.assertEqual(json.loads(text)["investigation"]["verdict"], "FALSE_POSITIVE")

    def test_guard_error_exits_nonzero(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            self._run(["alert", "triage", DE_ID], error=ValueError("still STATUS_IN_PROGRESS"))
        self.assertEqual(ctx.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
