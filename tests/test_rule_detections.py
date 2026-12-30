"""rule.detections.list: rule-ID normalization (incl. curated rejection), filters, bounded paging,
compact vs event-bearing records, capability metadata and the `secops rule detections` CLI."""

import argparse
import io
import json
import unittest
from contextlib import redirect_stdout
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

from secops_engine_sdk.adapters import GoogleSecOpsAdapter
from secops_engine_sdk.engine.domain import RuleDetectionBatch
from secops_engine_sdk.engine.workflows.rule_detections import (
    ListRuleDetectionsWorkflow,
    normalize_custom_rule_id,
    parse_rule_detection,
)

RID = "ru_022b1aec-c084-44e8-8e46-335a0df241b5"


def _raw(det_id: str = "de_1", with_events: bool = True) -> Dict[str, Any]:
    raw: Dict[str, Any] = {
        "type": "RULE_DETECTION",
        "id": det_id,
        "detectionTime": "2026-12-12T10:43:30Z",
        "createdTime": "2026-12-12T10:51:22.6Z",
        "timeWindow": {"startTime": "2026-12-12T10:33:30Z", "endTime": "2026-12-12T10:43:30Z"},
        "detection": [{
            "ruleName": "cymbal_rule",
            "ruleId": RID,
            "ruleVersion": RID + "@v_1797071159_360383000",
            "ruleType": "SINGLE_EVENT",
            "severity": "HIGH",
            "alertState": "ALERTING",
            "description": "desc",
            "urlBackToProduct": "https://example.invalid/alert?alertId=" + det_id,
            "detectionFields": [{"key": "src_ip", "value": "198.51.100.211", "source": "udm.principal.ip"}],
            "outcomes": [{"key": "risk_score", "value": "85"}, {"key": "event_count", "value": "1"}],
            "ruleLabels": [
                {"key": "mitre_attack_tactic", "value": "Initial Access, Execution"},
                {"key": "tactic", "value": "TA0001, TA0002"},
                {"key": "technique", "value": "T1190, T1059"},
                {"key": "mitre_attack_technique", "value": "T1190, T1059"},
                {"key": "tag", "value": "a"},
                {"key": "tag", "value": "b"},
            ],
        }],
    }
    if with_events:
        raw["collectionElements"] = [{"references": [{"event": {"metadata": {"id": "x"}}}], "label": "e"}]
    return raw


class _Adapter:
    def __init__(self, pages: List[Dict[str, Any]]):
        self.pages = pages
        self.calls: List[Dict[str, Any]] = []

    def list_rule_detections(self, **kwargs: Any) -> Dict[str, Any]:
        self.calls.append(kwargs)
        return self.pages[min(len(self.calls) - 1, len(self.pages) - 1)]


def _wf(pages):
    adapter = _Adapter(pages)
    return ListRuleDetectionsWorkflow(adapter), adapter


class RuleIdNormalization(unittest.TestCase):
    def test_accepts_ids_versions_and_resource_names(self) -> None:
        for value, expected in (
            (RID, RID),
            (RID + "@v_1797071159_360383000", RID + "@v_1797071159_360383000"),
            (RID + "@-", RID + "@-"),
            (f"projects/p/locations/us/instances/i/rules/{RID}", RID),
            (f"  {RID}  ", RID),
        ):
            with self.subTest(value=value):
                self.assertEqual(normalize_custom_rule_id(value), expected)

    def test_rejects_curated_and_malformed(self) -> None:
        with self.assertRaisesRegex(ValueError, "curated"):
            normalize_custom_rule_id("ur_e992117f-3fbf-4dd9-99ca-43794248bfe8")
        with self.assertRaisesRegex(ValueError, "curated"):
            normalize_custom_rule_id("projects/p/instances/i/curatedRules/ur_e992117f-3fbf-4dd9-99ca-43794248bfe8")
        for bad in ("", "abc", RID + "@v_1", RID + "/../x", "ru_123", None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                normalize_custom_rule_id(bad)  # type: ignore[arg-type]


class AdapterRequest(unittest.TestCase):
    def test_path_and_params(self) -> None:
        ad = GoogleSecOpsAdapter.__new__(GoogleSecOpsAdapter)
        ad.project_number, ad.location, ad.customer_id = "123", "us", "cust"
        ad._request = MagicMock(return_value={"detections": []})
        ad.list_rule_detections(RID, start_time="a", end_time="b", list_basis="CREATED_TIME",
                                alert_state="ALERTING", page_size=50, page_token="t")
        method, path = ad._request.call_args.args
        self.assertEqual((method, path),
                         ("GET", "/v1alpha/projects/123/locations/us/instances/cust/legacy:legacySearchDetections"))
        self.assertEqual(ad._request.call_args.kwargs["params"], {
            "rule_id": RID, "pageSize": 50, "startTime": "a", "endTime": "b", "listBasis": "CREATED_TIME",
            "alertState": "ALERTING", "pageToken": "t"})
        ad._request = MagicMock(return_value=[])
        with self.assertRaises(RuntimeError):
            ad.list_rule_detections(RID)


class Parsing(unittest.TestCase):
    def test_compact_record(self) -> None:
        d = parse_rule_detection(_raw())
        self.assertEqual((d.detection_id, d.rule_id, d.severity, d.alert_state, d.risk_score, d.rule_type),
                         ("de_1", RID, "HIGH", "ALERTING", 85, "SINGLE_EVENT"))
        self.assertEqual(d.detection_fields, {"src_ip": "198.51.100.211"})
        self.assertEqual(d.mitre_tactics, ["Initial Access", "Execution", "TA0001", "TA0002"])
        self.assertEqual(d.mitre_techniques, ["T1190", "T1059"])  # deduplicated across both label keys
        self.assertEqual(d.labels["tag"], ["a", "b"])
        self.assertEqual(d.window_start.isoformat(), "2026-12-12T10:33:30+00:00")
        self.assertIsNone(d.collection_elements)
        self.assertNotIn("collectionElements", d.raw)

    def test_events_opt_in_and_sparse_record(self) -> None:
        d = parse_rule_detection(_raw(), include_events=True)
        self.assertEqual(len(d.collection_elements or []), 1)
        self.assertIn("collectionElements", d.raw)
        sparse = parse_rule_detection({"id": "de_2", "detection": [{"outcomes": [{"key": "risk_score", "value": "n/a"}]}]})
        self.assertEqual((sparse.risk_score, sparse.detection_time, sparse.mitre_tactics), (None, None, []))
        self.assertEqual(parse_rule_detection({"id": "de_3"}).rule_id, "")


class WorkflowBehaviour(unittest.TestCase):
    def test_filters_normalized_and_basis_defaults_with_times(self) -> None:
        wf, ad = _wf([{"detections": [_raw()]}])
        batch = wf.execute(RID, start_time="s", end_time="e", alert_state="alerting")
        call = ad.calls[0]
        self.assertEqual((call["list_basis"], call["alert_state"], call["page_size"], call["page_token"]),
                         ("DETECTION_TIME", "ALERTING", 100, None))
        self.assertIsInstance(batch, RuleDetectionBatch)
        self.assertEqual((batch.list_basis, batch.alert_state, len(batch)), ("DETECTION_TIME", "ALERTING", 1))
        wf.execute(RID, list_basis="created_time")
        self.assertEqual(ad.calls[-1]["list_basis"], "CREATED_TIME")
        wf.execute(RID)
        self.assertIsNone(ad.calls[-1]["list_basis"])

    def test_argument_validation_makes_no_call(self) -> None:
        wf, ad = _wf([{"detections": []}])
        for kwargs in ({"alert_state": "UNSPECIFIED"}, {"list_basis": "NOW"}, {"max_results": 0},
                       {"max_results": True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                wf.execute(RID, **kwargs)
        with self.assertRaises(ValueError):
            wf.execute("ur_e992117f-3fbf-4dd9-99ca-43794248bfe8")
        self.assertEqual(ad.calls, [])

    def test_follows_tokens_and_caps_page_size(self) -> None:
        pages = [{"detections": [_raw("de_1")], "nextPageToken": "t2"},
                 {"detections": [_raw("de_2")], "nextPageToken": "t3"},
                 {"detections": [_raw("de_3")]}]
        wf, ad = _wf(pages)
        batch = wf.execute(RID, max_results=500)
        self.assertEqual([c["page_token"] for c in ad.calls], [None, "t2", "t3"])
        self.assertEqual(ad.calls[0]["page_size"], 100)
        self.assertEqual([d.detection_id for d in batch.detections], ["de_1", "de_2", "de_3"])
        self.assertFalse(batch.truncated)
        self.assertEqual(batch.provenance["pages"], 3)

    def test_truncation(self) -> None:
        wf, ad = _wf([{"detections": [_raw("a"), _raw("b"), _raw("c")]}])
        batch = wf.execute(RID, max_results=2)
        self.assertEqual((len(batch.detections), batch.truncated, ad.calls[0]["page_size"]), (2, True, 2))
        wf, _ = _wf([{"detections": [_raw("a"), _raw("b")], "nextPageToken": "t2"}])
        self.assertTrue(wf.execute(RID, max_results=2).truncated)
        wf, _ = _wf([{"detections": [_raw("a"), _raw("b")]}])
        self.assertFalse(wf.execute(RID, max_results=2).truncated)

    def test_max_pages_guard(self) -> None:
        wf, ad = _wf([{"detections": [], "nextPageToken": "again"}])
        batch = wf.execute(RID)
        self.assertEqual(len(ad.calls), ListRuleDetectionsWorkflow.MAX_PAGES)
        self.assertTrue(batch.truncated)

    def test_rejects_malformed_detections_field(self) -> None:
        wf, _ = _wf([{"detections": {"x": 1}}])
        with self.assertRaises(ValueError):
            wf.execute(RID)


def _engine():
    from secops_engine_sdk import SecOpsEngine
    from secops_engine_sdk.engine.registry import WorkflowRegistry

    return SecOpsEngine(adapter=object(), custom_registry=WorkflowRegistry())


class FacadeAndCapability(unittest.TestCase):
    def test_capability_metadata(self) -> None:
        cap = _engine().registry.get("rule.detections.list")
        self.assertEqual((cap.kind, cap.cardinality, cap.mcp_tool_name, cap.category),
                         ("query", "bounded", "list_rule_detections", "rule"))
        self.assertEqual(list(cap.side_effects), [])

    def test_facade_forwards(self) -> None:
        engine = _engine()
        recorder = MagicMock()
        engine._wf_cache["_list_rule_detections_wf"] = recorder
        engine.list_rule_detections(RID, alert_state="ALERTING", include_events=True, max_results=5)
        kw = recorder.execute.call_args.kwargs
        self.assertEqual((kw["rule_id"], kw["alert_state"], kw["include_events"], kw["max_results"]),
                         (RID, "ALERTING", True, 5))


class CliCommand(unittest.TestCase):
    def _run(self, argv: List[str]) -> str:
        from secops_engine_sdk.clients.cli.commands import detections as cli

        parser = argparse.ArgumentParser()
        cli.add_rule_parser(parser.add_subparsers(dest="command"))
        args = parser.parse_args(argv)
        engine = MagicMock()
        engine.list_rule_detections.return_value = RuleDetectionBatch(
            detections=[parse_rule_detection(_raw("de_1"), include_events="--events" in argv)],
            rule_id=RID, truncated=True)
        out = io.StringIO()
        with patch.object(cli, "make_engine", return_value=engine), redirect_stdout(out):
            cli.run_rule_cli(args)
        self._call = engine.list_rule_detections.call_args
        return out.getvalue()

    def test_text_output_and_arguments(self) -> None:
        text = self._run(["rule", "detections", RID, "--start", "s", "--end", "e", "--basis", "CREATED_TIME",
                          "--alerting", "--limit", "7"])
        self.assertEqual(self._call.args, (RID,))
        kw = self._call.kwargs
        self.assertEqual((kw["start_time"], kw["end_time"], kw["list_basis"], kw["alert_state"], kw["max_results"],
                          kw["include_events"]), ("s", "e", "CREATED_TIME", "ALERTING", 7, False))
        for expected in ("[ALERTING]", "risk 85", "src_ip=198.51.100.211", "T1190", "raise --limit"):
            self.assertIn(expected, text)

    def test_json_omits_events_unless_requested(self) -> None:
        rows = json.loads(self._run(["rule", "detections", RID, "--not-alerting", "--json"]))
        self.assertEqual(self._call.kwargs["alert_state"], "NOT_ALERTING")
        self.assertNotIn("collection_elements", rows[0])
        self.assertNotIn("raw", rows[0])
        rows = json.loads(self._run(["rule", "detections", RID, "--events", "--json"]))
        self.assertEqual(len(rows[0]["collection_elements"]), 1)


if __name__ == "__main__":
    unittest.main()
