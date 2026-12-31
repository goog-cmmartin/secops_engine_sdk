"""Detection Engineering stages (detection.tdo.generate, detection.synthetic_events.generate,
detection.coverage.evaluate/get, detection.rules.generate): input guard, TDO parsing and
ingestion annotation, unmodified TDO pass-through, event parsing, long-running coverage
polling and result shaping, rule meta parsing and compile check, adapter shapes,
capability metadata and CLI. Shapes follow the official REST reference and live calls
(2026-12-31)."""

import argparse
import base64
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace
from typing import Any, List
from unittest.mock import MagicMock, patch

from secops_engine_sdk.adapters import GoogleSecOpsAdapter
from secops_engine_sdk.engine.domain import (
    RuleCoverageResult,
    SyntheticEvent,
    TdoGenerateResult,
)
from secops_engine_sdk.engine.workflows.detection_engineering import (
    EvaluateRuleCoverageWorkflow,
    GenerateRulesWorkflow,
    GenerateSyntheticEventsWorkflow,
    GenerateTdoWorkflow,
    parse_tdo,
    rule_meta,
)

INST = "projects/123/locations/us/instances/cust"
TDO = {"id": "t02", "summary": "Encoded PowerShell downloads a file.",
       "mitreInfo": {"tactics": ["Command and Control"], "techniques": ["T1105 - Ingress Tool Transfer"],
                     "platform": "Windows", "procedure": "transfer_file_via_invoke_webrequest",
                     "detectionStrategy": "Network connection patterns"},
       "supportingEvidence": ["uses Invoke-WebRequest"], "observables": {"procedures": {"processes": ["powershell.exe"]}},
       "logTypes": ["CS_EDR", "MICROSOFT_DEFENDER_ENDPOINT", "SENTINEL_EDR"]}
RULE = '''rule ttp_powershell_external_web_connection {
    meta:
      rule_name = "PowerShell External Web Connection"
      description = "Detects PowerShell connecting to external IPs."
      severity = "Low"
      technique = "T1105"

  events:
    $e.metadata.event_type = "NETWORK_CONNECTION"
  condition:
    $e
}'''


class FakeAdapter:
    def __init__(self) -> None:
        self.calls: List[tuple] = []
        self.ops = [{"name": f"{INST}/operations/dea-1", "done": False}, {"name": f"{INST}/operations/dea-1", "done": True,
                     "response": {"coverageResults": [{"matchedRule": "ru_abc", "feedbackId": "f1",
                                                       "threatDetectionOpportunityId": "t02", "simulationId": "sim-9"}]}}]

    def generate_threat_detection_opportunity(self, threat):
        self.calls.append(("tdo", threat))
        return {"threatDetectionOpportunities": [TDO, dict(TDO, id="t03", logTypes=[])]}

    def generate_synthetic_events(self, tdo):
        self.calls.append(("events", tdo))
        udm = {"metadata": {"eventType": "PROCESS_LAUNCH", "logType": "CS_EDR", "eventTimestamp": "2026-12-31T15:46:50Z"}}
        return {"syntheticEvents": [{"rawLog": base64.b64encode(b'{"a": 1}').decode(), "udm": udm,
                                     "udmJson": json.dumps(udm)}, {"udm": udm}]}

    def evaluate_rule_coverage_long_running(self, tdo_id, udms_json, exclude_composite=False):
        self.calls.append(("coverage", tdo_id, udms_json, exclude_composite))
        return self.ops[0]

    def get_long_running_operation(self, name):
        self.calls.append(("poll", name))
        return self.ops[1]

    def generate_rules(self, tdo):
        self.calls.append(("rules", tdo))
        return {"generatedRules": [{"ruleText": RULE, "feedbackId": "fb"}]}


class Clock:
    def __init__(self) -> None:
        self.t = 0.0

    def now(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.t += s


class Tdo(unittest.TestCase):
    def test_parse(self) -> None:
        t = parse_tdo(TDO)
        self.assertEqual((t.id, t.techniques, t.platform, t.log_types), ("t02", ["T1105 - Ingress Tool Transfer"], "Windows",
                                                                         ["CS_EDR", "MICROSOFT_DEFENDER_ENDPOINT", "SENTINEL_EDR"]))
        self.assertIs(t.raw, TDO)

    def test_generate_with_ingestion_annotation_and_warnings(self) -> None:
        names = {"CS_EDR": "CrowdStrike Falcon", "MICROSOFT_DEFENDER_ENDPOINT": "Microsoft Defender for Endpoint",
                 "SENTINEL_EDR": "SentinelOne EDR"}
        wf = GenerateTdoWorkflow(FakeAdapter(), ingested_display_names=lambda h: {"CrowdStrike Falcon", "Okta"},
                                 log_type_display_names=lambda: names)
        res = wf.execute("  an attacker does x  ", ingestion_lookback_days=7)
        self.assertIsInstance(res, TdoGenerateResult)
        self.assertEqual(res.threat_chars, len("an attacker does x"))
        t02 = res.tdos[0]
        self.assertEqual(t02.log_type_ingestion, {"CS_EDR": True, "MICROSOFT_DEFENDER_ENDPOINT": False, "SENTINEL_EDR": False})
        self.assertEqual((t02.ingested_log_types, t02.missing_log_types),
                         (["CS_EDR"], ["MICROSOFT_DEFENDER_ENDPOINT", "SENTINEL_EDR"]))
        joined = " ".join(res.warnings)
        self.assertIn("2 TDOs generated", joined)
        self.assertIn("TDO t03 has no log types", joined)

    def test_no_ingested_log_types_warns(self) -> None:
        wf = GenerateTdoWorkflow(FakeAdapter(), ingested_display_names=lambda h: set(), log_type_display_names=lambda: {})
        res = wf.execute("x")
        self.assertTrue(any("none of its log types" in w for w in res.warnings))

    def test_input_guard_before_any_call(self) -> None:
        ad = FakeAdapter()
        for text, kwargs in (("", {}), ("x" * 4001, {})):
            with self.subTest(n=len(text)), self.assertRaises(ValueError):
                GenerateTdoWorkflow(ad).execute(text, **kwargs)
        self.assertEqual(ad.calls, [])
        GenerateTdoWorkflow(ad).execute("x" * 4001, max_chars=5000, check_ingestion=False)
        self.assertEqual(len(ad.calls), 1)


class Events(unittest.TestCase):
    def test_tdo_passed_unchanged_and_events_parsed(self) -> None:
        ad = FakeAdapter()
        res = GenerateSyntheticEventsWorkflow(ad).execute(parse_tdo(TDO))
        self.assertIs(ad.calls[0][1], TDO)
        self.assertEqual(res.tdo_id, "t02")
        ev = res.events[0]
        self.assertEqual((ev.event_type, ev.log_type, ev.raw_log), ("PROCESS_LAUNCH", "CS_EDR", '{"a": 1}'))
        self.assertTrue(ev.udm_json.startswith('{"metadata"'))
        self.assertIn("1 events have no udmJson", res.warnings[0])

    def test_refuses_without_log_types_or_id(self) -> None:
        for bad in (dict(TDO, logTypes=[]), {"summary": "no id"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                GenerateSyntheticEventsWorkflow(FakeAdapter()).execute(bad)


class Coverage(unittest.TestCase):
    def test_polls_and_shapes_result(self) -> None:
        ad, clock = FakeAdapter(), Clock()
        wf = EvaluateRuleCoverageWorkflow(ad, rule_name_lookup=lambda r: "My Rule", sleep=clock.sleep, clock=clock.now)
        res = wf.execute("t02", [SyntheticEvent(udm_json='{"a":1}'), '{"b":2}', ""], confirm=True, exclude_composite=True)
        self.assertEqual(ad.calls[0], ("coverage", "t02", ['{"a":1}', '{"b":2}'], True))
        self.assertIsInstance(res, RuleCoverageResult)
        self.assertEqual((res.done, res.covered, res.event_count, res.operation), (True, True, 2, f"{INST}/operations/dea-1"))
        m = res.matches[0]
        self.assertEqual((m.rule_id, m.rule_name, m.simulation_id, m.tdo_id), ("ru_abc", "My Rule", "sim-9", "t02"))
        self.assertEqual(clock.t, 60)

    def test_not_covered_error_and_timeout(self) -> None:
        ad = FakeAdapter()
        ad.ops[1] = {"name": "x/operations/dea-1", "done": True, "response": {}}
        res = EvaluateRuleCoverageWorkflow(ad, sleep=lambda s: None).execute("t02", ['{"a":1}'], confirm=True)
        self.assertEqual((res.covered, res.matches), (False, []))
        ad.ops[1] = {"name": "x/operations/dea-1", "done": True, "error": {"code": 13, "message": "boom"}}
        res = EvaluateRuleCoverageWorkflow(ad, sleep=lambda s: None).execute("t02", ['{"a":1}'], confirm=True)
        self.assertIsNone(res.covered)
        self.assertIn("boom", res.warnings[0])
        ad.ops[1] = {"name": "x/operations/dea-1", "done": False}
        clock = Clock()
        res = EvaluateRuleCoverageWorkflow(ad, sleep=clock.sleep, clock=clock.now).execute(
            "t02", ['{"a":1}'], confirm=True, timeout_s=120)
        self.assertTrue(res.timed_out)
        self.assertIsNone(res.covered)

    def test_no_wait_then_check(self) -> None:
        ad = FakeAdapter()
        wf = EvaluateRuleCoverageWorkflow(ad)
        res = wf.execute("t02", ['{"a":1}'], confirm=True, wait=False)
        self.assertEqual((res.done, res.covered), (False, None))
        self.assertEqual(wf.check(res.operation, tdo_id="t02").covered, True)

    def test_guards_before_any_call(self) -> None:
        for kwargs in (dict(tdo_id="", events=['{}']), dict(tdo_id="t02", events=[]),
                       dict(tdo_id="t02", events=['{}'], confirm=False)):
            ad = FakeAdapter()
            kwargs = {"confirm": True, **kwargs}
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                EvaluateRuleCoverageWorkflow(ad).execute(**kwargs)
            self.assertEqual(ad.calls, [])


class Rules(unittest.TestCase):
    def test_meta_and_name(self) -> None:
        self.assertEqual(rule_meta(RULE)["description"], "Detects PowerShell connecting to external IPs.")
        self.assertNotIn("events", rule_meta(RULE))

    def test_generate_with_verify(self) -> None:
        verify = MagicMock(return_value=SimpleNamespace(success=False, diagnostics=[
            SimpleNamespace(severity="ERROR", message="bad field"), SimpleNamespace(severity="WARNING", message="w")]))
        res = GenerateRulesWorkflow(FakeAdapter(), verify=verify).execute(TDO)
        r = res.rules[0]
        self.assertEqual((r.rule_name, r.meta["technique"], r.feedback_id, r.compiles, r.compile_errors),
                         ("ttp_powershell_external_web_connection", "T1105", "fb", False, ["bad field"]))
        self.assertIn("does not compile", res.warnings[0])
        ok = GenerateRulesWorkflow(FakeAdapter(), verify=lambda t: SimpleNamespace(success=True, diagnostics=[])).execute(TDO)
        self.assertEqual((ok.rules[0].compiles, ok.warnings), (True, []))
        nov = GenerateRulesWorkflow(FakeAdapter(), verify=verify).execute(TDO, verify=False)
        self.assertIsNone(nov.rules[0].compiles)


class AdapterRequests(unittest.TestCase):
    def test_paths_bodies_and_timeouts(self) -> None:
        ad = GoogleSecOpsAdapter.__new__(GoogleSecOpsAdapter)
        ad.project_number, ad.location, ad.customer_id = "123", "us", "cust"
        ad._request = MagicMock(return_value={"name": f"{INST}/operations/dea-1"})
        base = f"/v1alpha/{INST}"
        ad.generate_threat_detection_opportunity("t")
        self.assertEqual((ad._request.call_args.args, ad._request.call_args.kwargs["body"], ad._request.call_args.kwargs["timeout"]),
                         (("POST", f"{base}:generateThreatDetectionOpportunity"), {"threat": "t"}, 600.0))
        ad.generate_synthetic_events(TDO)
        self.assertEqual(ad._request.call_args.kwargs["body"], {"threatDetectionOpportunity": TDO})
        ad.evaluate_rule_coverage_long_running("t02", ["{}"], exclude_composite=True)
        self.assertEqual((ad._request.call_args.args[1], ad._request.call_args.kwargs["body"]),
                         (f"{base}:evaluateRuleCoverageLongRunning",
                          {"threatDetectionOpportunityEvents": [{"threatDetectionOpportunityId": "t02", "udmsJson": ["{}"]}],
                           "excludeCompositeCoverage": True}))
        ad.get_long_running_operation(f"{INST}/operations/dea-1")
        self.assertEqual(ad._request.call_args.args, ("GET", f"{base}/operations/dea-1"))
        for bad in ("dea-1", f"{INST}/operations/../x"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ad.get_long_running_operation(bad)
        ad.generate_rules(TDO)
        self.assertEqual(ad._request.call_args.args[1], f"{base}:generateRules")


def _engine():
    from secops_engine_sdk import SecOpsEngine
    from secops_engine_sdk.engine.registry import WorkflowRegistry

    return SecOpsEngine(adapter=object(), custom_registry=WorkflowRegistry())


class Capabilities(unittest.TestCase):
    def test_metadata_and_agent_exposure(self) -> None:
        engine = _engine()
        reads = {"detection.tdo.generate": "generate_threat_detection_opportunity",
                 "detection.synthetic_events.generate": "generate_synthetic_events",
                 "detection.rules.generate": "generate_rules", "detection.coverage.get": "get_rule_coverage"}
        for cap_id, mcp in reads.items():
            cap = engine.registry.get(cap_id)
            with self.subTest(cap_id=cap_id):
                self.assertEqual((cap.kind, cap.mcp_tool_name, cap.side_effects), ("query", mcp, []))
        cov = engine.registry.get("detection.coverage.evaluate")
        self.assertEqual((cov.kind, cov.side_effects), ("primitive", ["ingest_synthetic_events"]))
        from secops_engine_sdk.engine.agent_tools import build_registry_toolset

        names = {getattr(t, "__name__", "") for t in build_registry_toolset(engine)}
        self.assertNotIn("evaluate_rule_coverage_long_running", names)
        self.assertIn("generate_threat_detection_opportunity", names)

    def test_facade_forwards(self) -> None:
        engine = _engine()
        rec = MagicMock()
        engine._wf_cache["_evaluate_rule_coverage_wf"] = rec
        engine.evaluate_rule_coverage("t02", ["{}"], confirm=True)
        self.assertEqual(rec.execute.call_args.kwargs, {"tdo_id": "t02", "events": ["{}"], "confirm": True,
                                                        "exclude_composite": False, "wait": True, "timeout_s": 3600.0})
        engine.get_rule_coverage("op")
        self.assertEqual(rec.check.call_args.kwargs, {"operation": "op", "tdo_id": ""})


class Cli(unittest.TestCase):
    def _run(self, argv: List[str], method: str, result: Any = None, error: Exception = None):
        from secops_engine_sdk.clients.cli.commands import detections as cli

        parser = argparse.ArgumentParser()
        cli.add_detect_parser(parser.add_subparsers(dest="command"))
        args = parser.parse_args(argv)
        engine = MagicMock()
        getattr(engine, method).return_value = result
        if error:
            getattr(engine, method).side_effect = error
        out, err = io.StringIO(), io.StringIO()
        with patch.object(cli, "make_engine", return_value=engine), redirect_stdout(out), redirect_stderr(err):
            cli.run_detect_cli(args)
        return out.getvalue(), err.getvalue(), getattr(engine, method)

    def test_tdo_then_events_pick(self) -> None:
        t = parse_tdo(TDO)
        t.log_type_ingestion = {"CS_EDR": True}
        res = TdoGenerateResult(threat_chars=10, tdos=[t, parse_tdo(dict(TDO, id="t03"))], seconds=19.3)
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "tdo.json")
            text, _, _ = self._run(["detect", "tdo", "threat text", "--out", out], "generate_threat_detection_opportunities", res)
            self.assertIn("2 TDO(s) from 10 characters", text)
            self.assertIn("ingested: CS_EDR", text)
            with self.assertRaises(SystemExit):
                self._run(["detect", "events", out], "generate_synthetic_events")  # two TDOs, no --tdo-id
            _, _, m = self._run(["detect", "events", out, "--tdo-id", "t03"], "generate_synthetic_events",
                                SimpleNamespace(tdo_id="t03", events=[], seconds=1, warnings=[]))
            self.assertEqual(m.call_args.args[0]["id"], "t03")

    def test_coverage_api_error_exits_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "events.json")
            json.dump({"tdo_id": "t02", "events": [{"udm_json": "{}"}]}, open(path, "w"))
            with self.assertRaises(SystemExit) as ctx:
                self._run(["detect", "coverage", path, "--yes"], "evaluate_rule_coverage",
                          error=RuntimeError("Google SecOps API Error [503]: The service is currently unavailable."))
        self.assertEqual(ctx.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
