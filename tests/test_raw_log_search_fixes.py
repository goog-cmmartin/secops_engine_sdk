"""log.raw_logs.search fixes: bare terms wrapped as raw = "..." (validation unchanged), log-type
filtering via snapshotQuery (the logTypes field does not filter), larger baseline page for
filtered searches, and event-shaped match parsing. Behaviour verified live 2026-12-30."""

import unittest
from typing import Any, Dict, List
from unittest.mock import MagicMock

from secops_engine_sdk.adapters import GoogleSecOpsAdapter
from secops_engine_sdk.adapters.areas.search import raw_log_type_snapshot_query
from secops_engine_sdk.engine.workflows.raw_log_search import (
    FILTERED_MIN_PAGE_SIZE,
    SearchRawLogsWorkflow,
    ValidateRawLogQueryWorkflow,
    normalize_raw_log_query,
)

EVENT_MATCH = {
    "id": "AAAA",
    "logType": {"displayName": "Workspace Activities"},
    "event": {"name": "projects/p/events/AAAA", "udm": {"metadata": {
        "eventType": "USER_RESOURCE_ACCESS", "productName": "drive", "productEventType": "view",
        "ingestedTimestamp": "2026-12-30T20:20:02Z", "logType": "WORKSPACE_ACTIVITY"}}},
}


class QueryNormalization(unittest.TestCase):
    def test_bare_terms_are_wrapped_and_escaped(self) -> None:
        self.assertEqual(normalize_raw_log_query(" customerId "), ('raw = "customerId"', True))
        self.assertEqual(normalize_raw_log_query('"kind":"x"'), ('raw = "\\"kind\\":\\"x\\""', True))
        self.assertEqual(normalize_raw_log_query("a\\b"), ('raw = "a\\\\b"', True))

    def test_raw_and_parsed_queries_pass_through(self) -> None:
        for q in ('raw = "x"', "raw = /drive/", "raw != /x/", "RAW = /x/", "raw = /.*/ parsed = false",
                  "parsed = false"):
            with self.subTest(q=q):
                self.assertEqual(normalize_raw_log_query(q), (q, False))

    def test_validation_workflow_is_not_rewritten(self) -> None:
        adapter = MagicMock()
        adapter.validate_raw_log_query.return_value = {"queryType": "QUERY_TYPE_RAW_LOG_QUERY"}
        ValidateRawLogQueryWorkflow(adapter).execute("customerId")
        self.assertEqual(adapter.validate_raw_log_query.call_args.kwargs["raw_query"], "customerId")


class LogTypeFilter(unittest.TestCase):
    def test_snapshot_query(self) -> None:
        self.assertEqual(raw_log_type_snapshot_query(None), "")
        self.assertEqual(raw_log_type_snapshot_query(["workspace_activity"]), 'log_type = "WORKSPACE_ACTIVITY"')
        self.assertEqual(
            raw_log_type_snapshot_query(["WORKSPACE_ACTIVITY", "projects/p/logTypes/CHROME_MANAGEMENT", "WORKSPACE_ACTIVITY", " "]),
            'log_type = "WORKSPACE_ACTIVITY" OR log_type = "CHROME_MANAGEMENT"')
        for bad in ("bad type!", 'X" OR raw = "y', "A-B"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                raw_log_type_snapshot_query([bad])

    def test_adapter_body(self) -> None:
        ad = GoogleSecOpsAdapter.__new__(GoogleSecOpsAdapter)
        ad.project_number, ad.location, ad.customer_id = "123", "us", "cust"
        ad._request = MagicMock(return_value=[{"matches": []}])
        ad.search_raw_logs('raw = "x"', "s", "e", log_types=["OKTA"], page_size=1000)
        method, path = ad._request.call_args.args
        body = ad._request.call_args.kwargs["body"]
        self.assertEqual((method, path), ("POST", "/v1alpha/projects/123/locations/us/instances/cust:searchRawLogs"))
        self.assertEqual((body["snapshotQuery"], body["logTypes"], body["baselineQuery"]),
                         ('log_type = "OKTA"', [], 'raw = "x"'))
        ad.search_raw_logs('raw = "x"', "s", "e")
        self.assertEqual(ad._request.call_args.kwargs["body"]["snapshotQuery"], "")


class WorkflowBehaviour(unittest.TestCase):
    def _run(self, chunks: List[Dict[str, Any]], **kwargs: Any):
        adapter = MagicMock()
        adapter.search_raw_logs.return_value = chunks
        return SearchRawLogsWorkflow(adapter).execute(**kwargs), adapter.search_raw_logs.call_args.kwargs

    def test_rewrite_recorded(self) -> None:
        result, call = self._run([{"matches": []}], query="customerId")
        self.assertEqual((call["query"], result.query, result.query_rewritten), ('raw = "customerId"', 'raw = "customerId"', True))
        result, _ = self._run([{"matches": []}], query="raw = /x/")
        self.assertFalse(result.query_rewritten)

    def test_filtered_search_uses_larger_baseline_page_and_caps(self) -> None:
        many = [{"matches": [dict(EVENT_MATCH, id=f"id{i}") for i in range(5)]}]
        result, call = self._run(many, query="x", log_types="WORKSPACE_ACTIVITY", page_size=2)
        self.assertEqual((call["page_size"], call["log_types"]), (FILTERED_MIN_PAGE_SIZE, ["WORKSPACE_ACTIVITY"]))
        self.assertEqual((len(result.matches), result.has_more), (2, True))
        result, call = self._run(many, query="x", page_size=2)
        self.assertEqual(call["page_size"], 2)  # unfiltered: page size passed through

    def test_event_shaped_match_parsing(self) -> None:
        result, _ = self._run([{"matches": [EVENT_MATCH]}], query="x")
        m = result.matches[0]
        self.assertEqual((m.log_type, m.log_type_id, m.ingestion_time, m.summary, m.event_name, m.snippet),
                         ("Workspace Activities", "WORKSPACE_ACTIVITY", "2026-12-30T20:20:02Z",
                          "USER_RESOURCE_ACCESS drive view", "projects/p/events/AAAA", ""))

    def test_snippet_shaped_match_still_parsed(self) -> None:
        legacy = {"id": "B", "summary": "s", "snippet": {"snippet": "raw text", "ingestionTime": "t"},
                  "logType": {"displayName": "Okta"}}
        m = self._run([{"matches": [legacy]}], query="x")[0].matches[0]
        self.assertEqual((m.summary, m.snippet, m.ingestion_time, m.event_name), ("s", "raw text", "t", None))


if __name__ == "__main__":
    unittest.main()
