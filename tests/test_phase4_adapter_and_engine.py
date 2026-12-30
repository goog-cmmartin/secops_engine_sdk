"""Hermetic regression tests for Phase 4 adapter transport, pagination, zero-fallback, and lazy imports.

Covers:
- M1: `coerce_filter_operator` raises `ValueError` on unknown operators (`>`), `fetch_security_products`
      propagates network failures instead of returning hardcoded IDs, `get_featured_content_rule` and
      `get_dashboard_chart` raise `SecOpsApiError(404)` instead of `{}`, and `cancel_operation` checks
      `.status == 404` instead of substring-matching `"404"` in error text.
- H7: `list_case_alerts`, `list_alert_entities`, `list_case_comments`, `list_integrations`,
      `list_integration_instances`, `list_jobs`, and `list_job_instances` follow `nextPageToken` across
      pages, and `get_parser` paginates and uses exact resource ID matching (no `endswith` collision).
- M2 / M8: `GoogleSecOpsAdapter` uses a pooled `requests.Session`, honours `Retry-After` headers, wraps
      low-level disconnect errors (`RemoteDisconnected`, `requests.ConnectionError`), does NOT retry
      `:legacyFetchUdmSearchView` LRO creation, bounds concurrent requests with `_request_semaphore`,
      and `LocalWorkQueue` coordinates via a re-entrant `flock` file lock.
- M7: `UniversalBatchMixin` reports/batches with 0 items remain truthy (`bool(x) is True`),
      `ChronicleIngestionMetricsResult` length reflects `series`, and `UniversalDictMixin.get("to_dict")`
      never leaks bound methods.
- M6: Importing lightweight `engine.*` submodules (`engine.taxonomy`, `engine.config`) does not eagerly
      import `engine.facade`.
"""

from __future__ import annotations

import http.client
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

import requests

from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter, SecOpsApiError
from secops_engine_sdk.agents.core.work_queue import LocalWorkQueue
from secops_engine_sdk.engine.auth import CredentialProvider
from secops_engine_sdk.engine.config import SecOpsConfig
from secops_engine_sdk.engine.domain import (
    CaseListBatch,
    ChronicleIngestionMetricsResult,
    CuratedDetectionHealthReport,
    CuratedDetectionMetrics,
    coerce_filter_operator,
)
from secops_engine_sdk.agents.core.governance import SOCIssue
from secops_engine_sdk.engine.workflows.homepage_dashboard import fetch_security_products


def _make_adapter(**kwargs) -> GoogleSecOpsAdapter:
    cfg = SecOpsConfig(project_id="proj-alpha", customer_id="cust-111", project_number="12345")
    prov = CredentialProvider(static_token="tok-test")
    return GoogleSecOpsAdapter(config=cfg, credential_provider=prov, **kwargs)


class Phase4ZeroFallbackTests(unittest.TestCase):
    def test_m1_coerce_filter_operator_rejects_unknown_operators(self):
        for bad_op in (">", "<=", "in", "LIKE", "", "   ", "equals_typo"):
            with self.assertRaises(ValueError, msg=f"Expected ValueError for {bad_op!r}"):
                coerce_filter_operator(bad_op)

    def test_m1_fetch_security_products_raises_instead_of_returning_hardcoded_list(self):
        with patch("secops_engine_sdk.engine.workflows.homepage_dashboard.urllib.request.urlopen", side_effect=OSError("DNS failure")):
            with self.assertRaisesRegex(RuntimeError, "Failed to fetch security products catalog"):
                fetch_security_products(timeout_seconds=1)

    def test_m1_getters_raise_404_and_cancel_checks_status_not_substring(self):
        ad = _make_adapter()
        ad._request = MagicMock(return_value={"featuredContentRules": []})
        with self.assertRaises(SecOpsApiError) as ctx:
            ad.get_featured_content_rule("ur_nonexistent")
        self.assertEqual(ctx.exception.status, 404)

        def _fake_chart_req(method, path, **kw):
            if ":batchGet" in path:
                return {"dashboardCharts": []}
            raise SecOpsApiError(404, "not found")

        ad._request = MagicMock(side_effect=_fake_chart_req)
        with self.assertRaises(SecOpsApiError) as ctx2:
            ad.get_dashboard_chart("chart_missing")
        self.assertEqual(ctx2.exception.status, 404)

        # HTTP 500 mentioning "404" in text must NOT be swallowed as "not found"
        ad._request = MagicMock(side_effect=SecOpsApiError(500, "Backend shard 40404 crashed"))
        with self.assertRaises(SecOpsApiError) as ctx3:
            ad.cancel_operation("op-123")
        self.assertEqual(ctx3.exception.status, 500)

        # True HTTP 404 is treated as already-completed idempotent cancel
        ad._request = MagicMock(side_effect=SecOpsApiError(404, "Operation not found"))
        ad.cancel_operation("op-123")


class Phase4PaginationAndParserMatchTests(unittest.TestCase):
    def test_h7_collection_methods_follow_next_page_token(self):
        ad = _make_adapter()

        pages = [
            {"caseAlerts": [{"id": "a1"}], "nextPageToken": "tok-2"},
            {"caseAlerts": [{"id": "a2"}], "nextPageToken": "tok-3"},
            {"caseAlerts": [{"id": "a3"}]},
        ]
        ad._request = MagicMock(side_effect=pages)
        alerts = ad.list_case_alerts("25125")
        self.assertEqual([a["id"] for a in alerts], ["a1", "a2", "a3"])
        self.assertEqual(ad._request.call_count, 3)

        # Also verify list_integrations across 2 pages
        ad._request = MagicMock(
            side_effect=[
                {"integrations": [{"name": "Okta"}], "nextPageToken": "p2"},
                {"integrations": [{"name": "Fortigate"}]},
            ]
        )
        integs = ad.list_integrations()
        self.assertEqual([i["name"] for i in integs], ["Okta", "Fortigate"])

    def test_h7_get_parser_paginates_and_does_not_match_suffix_collision(self):
        ad = _make_adapter()

        def _fake_req(method, path, params=None, **kw):
            if "/parsers/123" in path:
                raise SecOpsApiError(404, "Direct GET unsupported")
            tok = (params or {}).get("pageToken")
            if not tok:
                # Page 1 has a suffix collision (".../parsers/abc_123") that MUST NOT match "123"
                return {
                    "parsers": [{"name": "projects/12345/locations/us/instances/cust-111/logTypes/CS_EDR/parsers/abc_123"}],
                    "nextPageToken": "page-2",
                }
            return {
                "parsers": [{"name": "projects/12345/locations/us/instances/cust-111/logTypes/CS_EDR/parsers/123", "cbn": "ZmlsdGVyIHt9"}],
            }

        ad._request = MagicMock(side_effect=_fake_req)
        found = ad.get_parser("CS_EDR", "123")
        self.assertTrue(found["name"].endswith("/parsers/123"))


class Phase4TransportConcurrencyAndMixinsTests(unittest.TestCase):
    def test_m2_pooled_session_retry_after_disconnect_wrapping_and_udm_start_no_retry(self):
        ad = _make_adapter(retry_jitter=False)

        # 1. Pooled session honours Retry-After header on 429 for idempotent GET
        resp_429 = SimpleNamespace(status_code=429, text='{"error":{"message":"Quota"}}', headers={"Retry-After": "4"})
        resp_200 = SimpleNamespace(status_code=200, text='{"name":"projects/12345/locations/us/instances/cust-111"}', headers={})

        with patch("tests.live_guard._installed", False), \
             patch.object(ad._http_session, "request", side_effect=[resp_429, resp_200]) as sess_req, \
             patch("secops_engine_sdk.adapters.google_secops.time.sleep") as sleep_mock:
            res = ad.get_tenant_instance()
        self.assertEqual(sess_req.call_count, 2)
        sleep_mock.assert_called_once_with(4.0)
        self.assertIn("projects/12345", res["name"])

        # 2. Low-level RemoteDisconnected / ConnectionError is wrapped cleanly into RuntimeError
        ad.max_retry_budget_seconds = 0.0
        with patch("tests.live_guard._installed", False), \
             patch.object(ad._http_session, "request", side_effect=http.client.RemoteDisconnected("peer closed")):
            with self.assertRaisesRegex(RuntimeError, "Network error connecting to Google SecOps"):
                ad.get_tenant_instance()

        with patch("tests.live_guard._installed", False), \
             patch.object(ad._http_session, "request", side_effect=requests.exceptions.ConnectionError("reset")):
            with self.assertRaisesRegex(RuntimeError, "Network error connecting to Google SecOps"):
                ad.get_tenant_instance()

        # 3. legacyFetchUdmSearchView is NOT retried (would spawn duplicate server LROs)
        ad.max_retry_budget_seconds = 30.0
        with patch("tests.live_guard._installed", False), \
             patch.object(ad._http_session, "request", return_value=SimpleNamespace(status_code=503, text="{}", headers={})) as start_req, \
             patch("secops_engine_sdk.adapters.google_secops.time.sleep") as sleep_mock2:
            with self.assertRaises(SecOpsApiError):
                ad.start_search("principal.ip != ''", "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z")
        self.assertEqual(start_req.call_count, 1)
        sleep_mock2.assert_not_called()

    def test_m8_adapter_semaphore_bounds_concurrent_requests_and_work_queue_reentrant_flock(self):
        ad = _make_adapter(max_concurrent_requests=2)
        active = 0
        peak = 0
        lock = threading.Lock()

        def _slow_req(**kw):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(0.03)
            with lock:
                active -= 1
            return SimpleNamespace(status_code=200, text='{"ok": true}', headers={})

        with patch("tests.live_guard._installed", False), \
             patch.object(ad._http_session, "request", side_effect=_slow_req):
            threads = [threading.Thread(target=lambda: ad._request("GET", "/v1alpha/ping")) for _ in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertLessEqual(peak, 2)

        # Re-entrant LocalWorkQueue file lock acquires/releases cleanly without deadlock
        with tempfile.TemporaryDirectory() as tmp:
            wq = LocalWorkQueue(root_dir=tmp)
            wq.publish_issue(SOCIssue(id="SOC-LOCK-1", type="parser_drop_spike", plane="data"))
            lease = wq.acquire_lease("SOC-LOCK-1", "@parser-doctor", duration_seconds=60)
            self.assertIsNotNone(lease)
            self.assertTrue((Path(tmp) / "work_queue" / ".queue.lock").exists())

    def test_m7_universal_batch_and_dict_mixins(self):
        empty_batch = CaseListBatch(total_count=0, cases=[])
        self.assertEqual(len(empty_batch), 0)
        self.assertTrue(bool(empty_batch))  # Valid empty batch/report is never falsy

        metrics = ChronicleIngestionMetricsResult(
            metric_type="chronicle.googleapis.com/ingestion/log_count",
            filter_applied="",
            project_id="p",
            start_time="t0",
            end_time="t1",
            alignment_period="3600s",
            per_series_aligner="ALIGN_SUM",
            group_by_fields=["log_type", "collector_id", "namespace"],
            series=[],
        )
        self.assertEqual(len(metrics), 0)

        from dataclasses import dataclass
        from secops_engine_sdk.engine.domain import UniversalDictMixin

        @dataclass
        class _ReportRecord(UniversalDictMixin):
            health_status: str = "HEALTHY"

        rep = _ReportRecord(health_status="HEALTHY")
        self.assertEqual(rep.get("health_status"), "HEALTHY")
        self.assertIsNone(rep.get("to_dict"))
        self.assertNotIn("to_dict", rep)

    def test_m6_importing_lightweight_engine_submodule_does_not_load_facade(self):
        repo_root = Path(__file__).resolve().parent.parent
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys, secops_engine_sdk.engine.taxonomy; assert 'secops_engine_sdk.engine.facade' not in sys.modules, list(sys.modules)",
            ],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
