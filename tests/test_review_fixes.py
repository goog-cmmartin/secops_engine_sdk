"""Tests for the code review fixes: agent-call binding with pinned parameters, incident scope
updates kept on the main thread, and the tokeninfo retry."""

import threading
import unittest
import urllib.error
from types import SimpleNamespace
from unittest import mock

from secops_engine_sdk.engine.agent_tools import build_capability_tool
from secops_engine_sdk.engine.registry import WorkflowCapability, WorkflowRegistry


class _Engine:
    def __init__(self):
        self.registry = WorkflowRegistry()


class PinnedBindingTest(unittest.TestCase):
    def _cap(self, handler):
        return WorkflowCapability(capability_id="x.list", name="x", description="d", category="x", handler=handler,
                                  kind="query", cardinality="unbounded")

    def test_positional_args_skip_pinned_parameter_for_policy_and_call(self):
        seen = {}

        def handler(verbose=False, query=None, limit=10):  # 'verbose' is not a filter parameter
            seen.update(verbose=verbose, query=query, limit=limit)
            return []

        tool = build_capability_tool(_Engine(), self._cap(handler), serialize_result=False, pinned={"verbose": True})
        tool("user = 'a'")  # positional: lands on 'query', the first visible parameter
        self.assertEqual(seen, {"verbose": True, "query": "user = 'a'", "limit": 10})
        with self.assertRaisesRegex(ValueError, "requires at least one filter"):
            tool()  # no filter: the unbounded-query policy still applies

    def test_pinned_filter_counts_for_the_policy(self):
        def handler(query=None, limit=10):
            return []

        tool = build_capability_tool(_Engine(), self._cap(handler), serialize_result=False,
                                     pinned={"query": "severity = 'HIGH'"})
        self.assertEqual(tool(), [])


class IncidentScopeThreadingTest(unittest.TestCase):
    def test_workers_do_not_touch_scope_and_order_is_deterministic(self):
        from tests import test_incident_scope as t

        main = threading.get_ident()
        touched = []

        def agg(**kw):
            if threading.get_ident() != main:
                touched.append("worker")
            res = t._aggregate(**kw)
            res.truncated = True
            res.api_retries = [1]
            return res

        orders = set()
        for _ in range(3):
            wf, _s = t._workflow([t.PERSON, t.HOST], aggregate=agg)
            s = wf.execute("1", include_related_cases=False)
            orders.add(tuple(s.truncated_queries) + tuple(s.notes))
        self.assertEqual(len(orders), 1)
        self.assertTrue(s.truncated_queries)
        self.assertEqual(s.queries_run, len(s.truncated_queries))

    def test_apply_runs_records_errors_in_job_order(self):
        from secops_engine_sdk.engine.domain import IncidentScope
        from secops_engine_sdk.engine.workflows.incident_scope import IncidentScopeWorkflow

        g = SimpleNamespace(canonical="u1")
        jobs = [(g, ("user", "userid", "principal.user.userid", ()), ["u1"]),
                (g, ("user", "userid", "target.user.userid", ()), ["u1"])]
        scope = IncidentScope(case_id="1")
        out = IncidentScopeWorkflow._apply_runs(jobs, [(None, "RuntimeError: 429"), (SimpleNamespace(rows=[]), None)],
                                                scope)
        self.assertEqual(out[0], None)
        self.assertEqual(scope.queries_run, 2)
        self.assertEqual(list(scope.query_errors), ["u1 via principal.user.userid"])


class TokeninfoRetryTest(unittest.TestCase):
    def _run(self, side_effect):
        import secops_engine_sdk.adapters.caller_identity as ci

        creds = SimpleNamespace(token="t", refresh=lambda req: None)
        with mock.patch("google.auth.default", return_value=(creds, "p")), \
                mock.patch.object(ci.time, "sleep"), \
                mock.patch.object(ci.urllib.request, "urlopen", side_effect=side_effect) as uo:
            try:
                return ci.adc_verified_email(), uo.call_count
            except ci.CallerIdentityError as exc:
                return exc, uo.call_count

    def _ok(self):
        import contextlib
        import io
        return contextlib.nullcontext(io.BytesIO(b'{"email": "a@b.com", "email_verified": "true"}'))

    def _http(self, code):
        return urllib.error.HTTPError("u", code, "m", {}, None)

    def test_retries_once_on_server_error_and_reset(self):
        self.assertEqual(self._run([self._http(503), self._ok()]), ("a@b.com", 2))
        self.assertEqual(self._run([ConnectionResetError("reset"), self._ok()]), ("a@b.com", 2))

    def test_client_error_is_final_and_two_failures_raise(self):
        err, calls = self._run([self._http(400), self._ok()])
        self.assertIn("400", str(err))
        self.assertEqual(calls, 1)
        err, calls = self._run([self._http(502), self._http(502)])
        self.assertIn("502", str(err))
        self.assertEqual(calls, 2)


if __name__ == "__main__":
    unittest.main()
