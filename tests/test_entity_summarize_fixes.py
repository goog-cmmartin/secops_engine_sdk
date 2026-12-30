"""entity.summarize fixes: FieldAndValue value types, per-type prevalence, response parsing
(prevalenceResult, fileMetadataAndProperties, entity type, first/last seen) and the
prevalence flag entity.investigate sends by entity ID."""

import unittest
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock

from secops_engine_sdk.engine.domain import EntitySummaryResult
from secops_engine_sdk.engine.workflows.entity_search import (
    InvestigateEntityWorkflow,
    SummarizeEntityWorkflow,
    normalize_summarize_value_type,
)

SHA = "9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28"


class _Adapter:
    def __init__(self, response: Optional[Dict[str, Any]] = None):
        self.response = response if response is not None else {"entities": [], "timeline": {}}
        self.calls: List[Dict[str, Any]] = []

    def summarize_entity(self, **kwargs: Any) -> Dict[str, Any]:
        self.calls.append(kwargs)
        return self.response


def _run(response=None, **kwargs):
    adapter = _Adapter(response)
    result = SummarizeEntityWorkflow(adapter).execute(**kwargs)
    return result, adapter.calls[-1] if adapter.calls else None


class ValueTypes(unittest.TestCase):
    def test_detected_types_map_to_field_and_value_enum(self) -> None:
        cases = {
            "8.8.8.8": "ASSET_IP_ADDRESS",
            "webcindario.com": "DOMAIN_NAME",
            SHA: "HASH_SHA256",
            "mahan.a@bank.example.com": "EMAIL",  # IoC enum would send EMAIL_ADDRESS (rejected)
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                result, call = _run(field_value=value)
                self.assertEqual(call["value_type"], expected)
                self.assertEqual(result.value_type, expected)

    def test_aliases_are_normalized(self) -> None:
        for alias, expected in (("ip", "ASSET_IP_ADDRESS"), ("USER_ID", "USERNAME"), ("EMAIL_ADDRESS", "EMAIL"),
                                ("MAC_ADDRESS", "MAC"), ("domain", "DOMAIN_NAME"), ("sha1", "HASH_SHA1"),
                                ("HOSTNAME", "HOSTNAME"), ("HASH_MD5", "HASH_MD5")):
            with self.subTest(alias=alias):
                self.assertEqual(normalize_summarize_value_type(alias), expected)
        _, call = _run(field_value="mahan.a", value_type="USER_ID")
        self.assertEqual(call["value_type"], "USERNAME")

    def test_url_has_no_value_type(self) -> None:
        adapter = _Adapter()
        with self.assertRaisesRegex(ValueError, "search_udm"):
            SummarizeEntityWorkflow(adapter).execute(field_value="https://example.com/a.exe")
        self.assertEqual(adapter.calls, [])


class Prevalence(unittest.TestCase):
    def test_auto_on_for_domains_and_hashes_only(self) -> None:
        for value, expected in (("webcindario.com", True), (SHA, True), ("8.8.8.8", False),
                                ("mahan.a@bank.example.com", False)):
            with self.subTest(value=value):
                result, call = _run(field_value=value)
                self.assertIs(call["return_prevalence"], expected)
                self.assertIs(result.prevalence_requested, expected)
        _, call = _run(field_value="CYM-HOST-01", value_type="HOSTNAME")
        self.assertFalse(call["return_prevalence"])

    def test_auto_off_by_entity_id_and_explicit_true_passes(self) -> None:
        _, call = _run(entity_id="Cgw4MC42Ni44OC4xNDYQZA")
        self.assertFalse(call["return_prevalence"])
        self.assertNotIn("value_type", call)
        _, call = _run(entity_id="abc", return_prevalence=True)
        self.assertTrue(call["return_prevalence"])

    def test_explicit_true_rejected_for_unsupported_value_types(self) -> None:
        for value_type in ("ASSET_IP_ADDRESS", "IP", "HOSTNAME", "USERNAME", "EMAIL"):
            adapter = _Adapter()
            with self.subTest(value_type=value_type), self.assertRaisesRegex(ValueError, "prevalence"):
                SummarizeEntityWorkflow(adapter).execute(field_value="x", value_type=value_type,
                                                         return_prevalence=True)
            self.assertEqual(adapter.calls, [])

    def test_explicit_false_for_hash(self) -> None:
        _, call = _run(field_value=SHA, return_prevalence=False)
        self.assertFalse(call["return_prevalence"])

    def test_requires_entity_id_or_value(self) -> None:
        with self.assertRaises(ValueError):
            SummarizeEntityWorkflow(_Adapter()).execute()


class ResponseParsing(unittest.TestCase):
    def test_live_shaped_hash_response(self) -> None:
        response = {
            "entities": [{"name": "projects/p/entities/x", "metadata": {
                "entityType": "FILE",
                "interval": {"startTime": "2026-03-24T22:00:00Z", "endTime": "2026-12-29T17:00:00Z"}}}],
            "timeline": {},
            "prevalenceResult": [{"prevalenceTime": "2026-03-24T00:00:00Z", "count": 3}, "junk"],
            "fileMetadataAndProperties": {"metadata": [{"key": "File Size", "value": "57344B"}]},
            "widgetMetadata": {"detections": 62, "total": 70},
        }
        result, _ = _run(response, field_value=SHA)
        self.assertIsInstance(result, EntitySummaryResult)
        self.assertEqual(result.entity_type, "FILE")
        self.assertEqual(result.prevalence_timeline, [{"prevalenceTime": "2026-03-24T00:00:00Z", "count": 3}])
        self.assertEqual(result.file_metadata["metadata"][0]["value"], "57344B")
        self.assertEqual((result.first_seen, result.last_seen), ("2026-03-24T22:00:00Z", "2026-12-29T17:00:00Z"))
        self.assertEqual(result.prevalence, {})

    def test_multiple_entities_span_and_legacy_keys(self) -> None:
        response = {
            "entities": [
                {"metadata": {"entityType": "USER", "interval": {"startTime": "2026-05-01T00:00:00Z",
                                                                 "endTime": "2026-06-01T00:00:00Z"}}},
                {"metadata": {"entityType": "USER", "interval": {"startTime": "2026-02-01T00:00:00Z",
                                                                 "endTime": "2026-12-01T00:00:00Z"}}},
                "not-a-dict",
            ],
            "prevalence": {"legacy": 1},
            "fileMetadata": {"old": True},
        }
        result, _ = _run(response, field_value="mahan.a", value_type="USERNAME")
        self.assertEqual(len(result.entities), 2)
        self.assertEqual((result.first_seen, result.last_seen), ("2026-02-01T00:00:00Z", "2026-12-01T00:00:00Z"))
        self.assertEqual((result.prevalence, result.file_metadata), ({"legacy": 1}, {"old": True}))

    def test_empty_response(self) -> None:
        result, _ = _run({}, field_value="8.8.8.8")
        self.assertEqual((result.entity_type, result.first_seen, result.prevalence_timeline), ("", None, []))


class InvestigateSummaryStage(unittest.TestCase):
    """Graph events carry no summarize entity ID, so investigate summarizes by value."""

    def _investigate(self, indicator: str):
        graph = MagicMock()
        graph.execute.return_value = MagicMock(events=[MagicMock()], received_count=1, error=None)
        summarize = MagicMock()
        summarize.execute.return_value = EntitySummaryResult(entity_id=indicator)
        wf = InvestigateEntityWorkflow(
            search_graph_wf=graph,
            search_from_entity_wf=None,
            search_iocs_wf=None,
            search_cases_wf=None,
            summarize_entity_wf=summarize,
        )
        return wf.execute(indicator, include_cases=False), summarize

    def test_summarizes_by_value_and_detected_type(self) -> None:
        for indicator, value_type in (("80.66.88.146", "ASSET_IP_ADDRESS"), ("webcindario.com", "DOMAIN_NAME"),
                                      (SHA, "HASH_SHA256")):
            with self.subTest(indicator=indicator):
                report, summarize = self._investigate(indicator)
                kwargs = summarize.execute.call_args.kwargs
                self.assertEqual((kwargs["field_value"], kwargs["value_type"]), (indicator, value_type))
                self.assertNotIn("entity_id", kwargs)
                self.assertNotIn("return_prevalence", kwargs)  # workflow picks it per type
                self.assertIsNotNone(report.entity_summary)

    def test_skipped_when_graph_finds_nothing(self) -> None:
        graph = MagicMock()
        graph.execute.return_value = MagicMock(events=[], received_count=0, error=None)
        summarize = MagicMock()
        report = InvestigateEntityWorkflow(graph, None, None, None, summarize).execute("80.66.88.146",
                                                                                     include_cases=False)
        summarize.execute.assert_not_called()
        self.assertIsNone(report.entity_summary)

    def test_types_without_value_type_skip_the_stage(self) -> None:
        report, summarize = self._investigate("https://example.com/a.exe")
        summarize.execute.assert_not_called()
        self.assertIsNone(report.entity_summary)
        self.assertNotIn("entity_summary", report.stage_errors)

    def test_summary_errors_are_reported(self) -> None:
        graph = MagicMock()
        graph.execute.return_value = MagicMock(events=[MagicMock()], received_count=1, error=None)
        summarize = MagicMock()
        summarize.execute.side_effect = RuntimeError("400")
        wf = InvestigateEntityWorkflow(graph, None, None, None, summarize)
        report = wf.execute("80.66.88.146", include_cases=False)
        self.assertIn("entity_summary", report.stage_errors)


if __name__ == "__main__":
    unittest.main()
