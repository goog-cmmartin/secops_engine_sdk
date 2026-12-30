"""Phase 5: failed-search visibility, search_udm keyword strictness, list_cases bounds,
adapter response/ID validation, evidence_path check."""

from dataclasses import replace
import sys
import unittest
from pathlib import Path
from unittest import mock

from secops_engine_sdk.engine.domain import (
    LifecycleState,
    SearchRequest,
    SearchSession,
    StatsSearchSession,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
LEXER_ERROR = "compilation error parsing query: lexer error: token recognition error at: '''"


def _failed_session() -> SearchSession:
    return SearchSession(
        session_id="s-1",
        request=SearchRequest(query="metadata.event_type = 'USER_LOGIN'", start_time="a", end_time="b"),
        lifecycle=LifecycleState.FAILED,
        error=LEXER_ERROR,
    )


def _engine():
    from secops_engine_sdk import SecOpsEngine
    from secops_engine_sdk.engine.registry import WorkflowRegistry

    return SecOpsEngine(adapter=object(), custom_registry=WorkflowRegistry())


class SearchFailureVisibilityOffline(unittest.TestCase):
    def test_succeeded_only_when_completed(self) -> None:
        self.assertFalse(_failed_session().succeeded)
        self.assertTrue(SearchSession(lifecycle=LifecycleState.COMPLETED).succeeded)
        self.assertFalse(SearchSession(lifecycle=LifecycleState.CANCELLED).succeeded)
        stats = StatsSearchSession(lifecycle=LifecycleState.FAILED, error="bad stats query")
        self.assertFalse(stats.succeeded)
        with self.assertRaises(RuntimeError):
            stats.raise_for_failure()
        with self.assertRaises(RuntimeError):
            _failed_session().raise_for_failure()

    def test_failed_search_result_payload(self) -> None:
        from secops_engine_sdk.engine.agent_tools import FAILED_SEARCH_NOTE, failed_search_result

        payload = failed_search_result(_failed_session())
        self.assertEqual(payload["status"], "FAILED")
        self.assertEqual(payload["error"], LEXER_ERROR)
        self.assertEqual(payload["query"], "metadata.event_type = 'USER_LOGIN'")
        self.assertEqual(payload["note"], FAILED_SEARCH_NOTE)
        self.assertNotIn("events", payload)
        self.assertIsNone(failed_search_result(SearchSession(lifecycle=LifecycleState.COMPLETED)))
        self.assertIsNone(failed_search_result({"events": []}))
        self.assertEqual(
            failed_search_result(StatsSearchSession(lifecycle=LifecycleState.FAILED, error="x"))["status"], "FAILED"
        )

    def test_registry_tool_returns_explicit_failure(self) -> None:
        from secops_engine_sdk.engine.agent_tools import build_capability_tool

        engine = _engine()
        cap = replace(engine.registry.get("search.udm"), handler=lambda **kwargs: _failed_session())
        tool = build_capability_tool(engine, cap, enforce_agent_policy=False)
        result = tool(query="metadata.event_type = 'USER_LOGIN'")
        self.assertEqual(result["status"], "FAILED")
        self.assertIn("token recognition error", result["error"])

        ok = replace(cap, handler=lambda **kwargs: SearchSession(lifecycle=LifecycleState.COMPLETED))
        self.assertEqual(build_capability_tool(engine, ok, enforce_agent_policy=False)(query="x")["lifecycle"],
                         "completed")

    def test_fleet_agent_tool_returns_explicit_failure(self) -> None:
        from secops_engine_sdk.agents.generated.raw_log_agent import RawLogAgentAgent

        engine = _engine()
        agent = RawLogAgentAgent(engine=engine)
        cap = replace(engine.registry.get("search.udm"), handler=lambda **kwargs: _failed_session())
        with mock.patch.object(engine.registry, "validate_agent_call", return_value=None):
            agent.bind_capability(cap)
            result = agent._tools[cap.mcp_tool_name](query="metadata.event_type = 'USER_LOGIN'")
        self.assertEqual(result["status"], "FAILED")
        self.assertIn("does NOT mean there is no matching telemetry", result["note"])


class SearchUdmKeywordsOffline(unittest.TestCase):
    def test_misspelled_keyword_raises(self) -> None:
        with self.assertRaises(TypeError):
            _engine().search_udm('metadata.event_type = "USER_LOGIN"', look_back_hours=1)

    def test_signature_has_no_var_keyword(self) -> None:
        import inspect

        from secops_engine_sdk import SecOpsEngine

        kinds = {p.kind for p in inspect.signature(SecOpsEngine.search_udm).parameters.values()}
        self.assertNotIn(inspect.Parameter.VAR_KEYWORD, kinds)


class ListCasesBoundsOffline(unittest.TestCase):
    def _resolved(self, **kwargs):
        engine = _engine()
        recorder = mock.MagicMock()
        engine._wf_cache["_list_cases_wf"] = recorder
        engine.list_cases(**kwargs)
        call = recorder.execute.call_args.kwargs
        return call["max_results"], call["page_size"]

    def test_resolution_table(self) -> None:
        self.assertEqual(self._resolved(), (1000, 1000))
        self.assertEqual(self._resolved(page_size=10), (10, 10))
        self.assertEqual(self._resolved(max_results=10), (10, 10))
        self.assertEqual(self._resolved(max_results=50, page_size=10), (50, 10))
        self.assertEqual(self._resolved(max_results=5000), (5000, 1000))

    def test_invalid_bounds_still_rejected_by_workflow(self) -> None:
        from secops_engine_sdk.engine.workflows.case_list import ListCasesWorkflow

        engine = _engine()
        engine._wf_cache["_list_cases_wf"] = ListCasesWorkflow(adapter=object())
        with self.assertRaises(ValueError):
            engine.list_cases(page_size=0)
        with self.assertRaises(ValueError):
            engine.list_cases(max_results=-1)


class AdapterValidationOffline(unittest.TestCase):
    def _adapter(self):
        from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter

        ad = GoogleSecOpsAdapter.__new__(GoogleSecOpsAdapter)
        ad.project_id, ad.project_number, ad.location, ad.customer_id = "proj-1234", "123", "us", "cust"
        return ad

    def test_non_object_responses_raise(self) -> None:
        ad = self._adapter()
        with mock.patch.object(ad, "_request", return_value=["unexpected"]):
            with self.assertRaises(RuntimeError):
                ad.add_case_alert_entity("1", "2", "10.0.0.1")
            with self.assertRaises(RuntimeError):
                ad.batch_update_curated_ruleset_deployments([{"x": 1}])
        with mock.patch.object(ad, "_request", return_value={}):
            self.assertEqual(ad.add_case_alert_entity("1", "2", "10.0.0.1"), {})

    def test_project_ids_validated(self) -> None:
        ad = self._adapter()
        with mock.patch.object(ad, "_request", return_value={}) as req:
            ad.query_cloud_monitoring_time_series("f", "s", "e", project_id="my-project-01")
            self.assertIn("/projects/my-project-01/timeSeries", req.call_args.args[1])
            ad.query_cloud_monitoring_time_series("f", "s", "e", project_id="123456789012")
            ad.query_cloud_logging("f", project_ids=["example.com:legacy-proj", "my-project-01"])
            for bad in ("x/../y", "proj?alt=1", "UPPERCASE", "a", "trailing-", "has space"):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        ad.query_cloud_monitoring_time_series("f", "s", "e", project_id=bad)
                    with self.assertRaises(ValueError):
                        ad.query_cloud_logging("f", project_ids=[bad])


class EvidencePathCheckOffline(unittest.TestCase):
    def test_committed_paths_exist_and_missing_is_reported(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "scripts"))
        try:
            import ci_checks
        finally:
            sys.path.pop(0)
        from secops_engine_sdk.engine.registry import registry

        self.assertEqual(ci_checks.check_evidence_paths(), [])
        cap = registry.list_capabilities()[0]
        bad = [replace(cap, evidence_path="discovery/observations/missing.md"),
               replace(cap, evidence_path="../outside.md"),
               replace(cap, evidence_path="evidence/search/udm")]
        with mock.patch.object(type(registry), "list_capabilities", return_value=bad):
            errors = ci_checks.check_evidence_paths()
        self.assertEqual(len(errors), 2)


if __name__ == "__main__":
    unittest.main()
