"""integration.actions.list: adapter request shape, filter builder, configured-instance
annotation, bounds/truncation, capability metadata and the `secops integration actions` CLI."""

import argparse
import io
import unittest
from contextlib import redirect_stdout
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

from secops_engine_sdk.adapters import GoogleSecOpsAdapter
from secops_engine_sdk.engine.domain import IntegrationAction, IntegrationActionBatch, IntegrationInstance
from secops_engine_sdk.engine.workflows.integration import (
    ListIntegrationActionsWorkflow,
    build_integration_action_filter,
)


def _bare_adapter(response: Any) -> GoogleSecOpsAdapter:
    ad = GoogleSecOpsAdapter.__new__(GoogleSecOpsAdapter)
    ad.project_id = "proj-test"
    ad.project_number = "123456789"
    ad.location = "us"
    ad.customer_id = "00000000-0000-0000-0000-000000000001"
    ad._request = MagicMock(return_value=response)
    return ad


def _action(integration: str, action_id: str, enabled: bool = True, **extra: Any) -> Dict[str, Any]:
    raw = {
        "name": f"projects/p/locations/us/instances/i/integrations/{integration}/actions/{action_id}",
        "id": action_id,
        "integration": integration,
        "displayName": f"{integration} {action_id}",
        "enabled": enabled,
    }
    raw.update(extra)
    return raw


def _instance(integration: str, env: str, configured: bool = True) -> IntegrationInstance:
    return IntegrationInstance(
        identifier=f"{integration}-{env}",
        integration_identifier=integration,
        display_name=integration,
        environment=env,
        is_configured=configured,
        is_remote=False,
        is_system_default=False,
    )


class _FakeAdapter:
    """Serves pre-built action pages in order and records each call."""

    def __init__(self, pages: List[Dict[str, Any]]):
        self.pages = pages
        self.calls: List[Dict[str, Any]] = []

    def list_integration_actions(self, **kwargs: Any) -> Dict[str, Any]:
        self.calls.append(kwargs)
        return self.pages[len(self.calls) - 1]


class _FakeInstances:
    def __init__(self, instances: List[IntegrationInstance], error: Optional[Exception] = None):
        self.instances = instances
        self.error = error
        self.calls: List[Optional[str]] = []

    def execute(self, integration_id: Optional[str] = None, environment: Optional[str] = None):
        self.calls.append(integration_id)
        if self.error:
            raise self.error
        return self.instances


def _workflow(pages, instances=(), error=None):
    adapter = _FakeAdapter(list(pages))
    inst = _FakeInstances(list(instances), error)
    return ListIntegrationActionsWorkflow(adapter, instances_workflow=inst), adapter, inst


class AdapterRequestShape(unittest.TestCase):
    def test_path_params_and_default_field_mask(self) -> None:
        ad = _bare_adapter({"actions": []})
        ad.list_integration_actions()
        method, path = ad._request.call_args.args
        params = ad._request.call_args.kwargs["params"]
        self.assertEqual(method, "GET")
        self.assertEqual(
            path,
            "/v1alpha/projects/123456789/locations/us/instances/"
            "00000000-0000-0000-0000-000000000001/integrations/-/actions",
        )
        self.assertEqual(params["pageSize"], 1000)
        fields = params["fields"].split(",")
        self.assertIn("actions.enabled", fields)
        self.assertIn("nextPageToken", fields)
        self.assertNotIn("actions.script", fields)
        self.assertNotIn("actions.aiDescription", fields)
        for absent in ("filter", "orderBy", "pageToken"):
            self.assertNotIn(absent, params)

    def test_opt_in_fields_filter_order_and_token(self) -> None:
        ad = _bare_adapter({"actions": []})
        ad.list_integration_actions(
            integration_id="Google Threat Intelligence",
            filter="Custom=true",
            order_by="DisplayName asc",
            page_size=50,
            page_token="tkn-abc",
            include_script=True,
            include_ai_description=True,
        )
        path = ad._request.call_args.args[1]
        params = ad._request.call_args.kwargs["params"]
        self.assertTrue(path.endswith("/integrations/Google%20Threat%20Intelligence/actions"))
        self.assertIn("actions.script", params["fields"].split(","))
        self.assertIn("actions.aiDescription", params["fields"].split(","))
        self.assertEqual(
            (params["filter"], params["orderBy"], params["pageSize"], params["pageToken"]),
            ("Custom=true", "DisplayName asc", 50, "tkn-abc"),
        )

    def test_rejects_path_traversal_and_non_dict_response(self) -> None:
        with self.assertRaises(ValueError):
            _bare_adapter({}).list_integration_actions(integration_id="../cases")
        with self.assertRaises(RuntimeError):
            _bare_adapter("<html>").list_integration_actions()


class FilterBuilder(unittest.TestCase):
    def test_typed_clauses_and_raw_passthrough(self) -> None:
        self.assertIsNone(build_integration_action_filter())
        self.assertEqual(build_integration_action_filter(custom=False), "Custom=false")
        self.assertEqual(build_integration_action_filter(raw_filter=' Author="Admin" '), 'Author="Admin"')
        self.assertEqual(
            build_integration_action_filter(True, False, 'Block "IP" \\x', 'Author="Admin"'),
            'Custom=true AND Enabled=false AND DisplayName="Block \\"IP\\" \\\\x" AND (Author="Admin")',
        )

    def test_rejects_control_characters(self) -> None:
        with self.assertRaises(ValueError):
            build_integration_action_filter(display_name="Ping\nOR Custom=true")


class WorkflowAnnotation(unittest.TestCase):
    def test_configured_environments_and_runnable(self) -> None:
        page = {"actions": [
            _action("VirusTotal", "a1"),
            _action("VirusTotal", "a2", enabled=False),
            _action("Anomali", "a3"),
            _action("Wiz", "a4"),
        ]}
        instances = [
            _instance("VirusTotal", "Cymbal"),
            _instance("VirusTotal", "*"),
            _instance("VirusTotal", "*"),  # duplicate env collapses
            _instance("Wiz", "*", configured=False),  # unconfigured instance does not count
        ]
        wf, adapter, inst = _workflow([page], instances)
        batch = wf.execute()
        self.assertIsInstance(batch, IntegrationActionBatch)
        by_id = {a.action_id: a for a in batch.actions}
        self.assertEqual(by_id["a1"].configured_environments, ["*", "Cymbal"])
        self.assertTrue(by_id["a1"].has_configured_instance)
        self.assertTrue(by_id["a1"].runnable)
        self.assertFalse(by_id["a2"].runnable)  # disabled
        self.assertTrue(by_id["a2"].has_configured_instance)
        for aid in ("a3", "a4"):
            self.assertEqual(by_id[aid].configured_environments, [])
            self.assertFalse(by_id[aid].has_configured_instance)
            self.assertFalse(by_id[aid].runnable)
        self.assertEqual(inst.calls, [None])  # one instances call for '-'
        self.assertEqual(batch.provenance["integrations_with_configured_instances"], 1)
        self.assertFalse(batch.truncated)

    def test_environment_scoping_and_runnable_only(self) -> None:
        page = {"actions": [_action("VirusTotal", "a1"), _action("Splunk", "a2"), _action("Okta", "a3")]}
        instances = [
            _instance("VirusTotal", "*"),
            _instance("Splunk", "Cymbal"),
            _instance("Okta", "Default Environment"),
        ]
        wf, _, _ = _workflow([page], instances)
        batch = wf.execute(environment="Cymbal", runnable_only=True)
        self.assertEqual([a.action_id for a in batch.actions], ["a1", "a2"])  # global + matching env
        self.assertEqual(batch.environment, "Cymbal")
        self.assertTrue(IntegrationAction(name="", action_id="x", integration="Okta", display_name="",
                                          configured_environments=["Default Environment"])
                        .runnable_in("Default Environment"))

    def test_single_integration_scopes_instance_lookup_and_request(self) -> None:
        wf, adapter, inst = _workflow([{"actions": [_action("VirusTotal", "a1")]}], [_instance("VirusTotal", "*")])
        wf.execute(integration_id="VirusTotal", custom=True, order_by="DisplayName asc")
        self.assertEqual(inst.calls, ["VirusTotal"])
        call = adapter.calls[0]
        self.assertEqual((call["integration_id"], call["filter"], call["order_by"]),
                         ("VirusTotal", "Custom=true", "DisplayName asc"))
        self.assertFalse(call["include_script"])

    def test_instance_status_off_skips_lookup(self) -> None:
        wf, _, inst = _workflow([{"actions": [_action("VirusTotal", "a1")]}])
        batch = wf.execute(include_instance_status=False)
        self.assertEqual(inst.calls, [])
        a = batch.actions[0]
        self.assertIsNone(a.configured_environments)
        self.assertIsNone(a.runnable)
        self.assertIsNone(a.runnable_in("Cymbal"))
        self.assertFalse(batch.instance_status_included)

    def test_instance_errors_propagate(self) -> None:
        wf, adapter, _ = _workflow([{"actions": []}], error=RuntimeError("403 instances"))
        with self.assertRaises(RuntimeError):
            wf.execute()
        self.assertEqual(adapter.calls, [])

    def test_argument_validation(self) -> None:
        wf, _, _ = _workflow([{"actions": []}])
        for kwargs in (
            {"max_results": 0},
            {"max_results": True},
            {"page_size": 1001},
            {"page_size": 0},
            {"runnable_only": True, "include_instance_status": False},
            {"environment": "Cymbal", "include_instance_status": False},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                wf.execute(**kwargs)

    def test_rejects_malformed_actions_field(self) -> None:
        wf, _, _ = _workflow([{"actions": {"oops": 1}}])
        with self.assertRaises(ValueError):
            wf.execute(include_instance_status=False)

    def test_parses_typed_fields(self) -> None:
        raw = _action("VirusTotal", "a1", custom=True, actionType="STANDARD", timeoutSeconds="600",
                      entityTypes=["ADDRESS"], aiCategories=["ENRICHMENT"], script="print(1)")
        raw["async"] = True
        wf, _, _ = _workflow([{"actions": [raw]}])
        a = wf.execute(include_instance_status=False).actions[0]
        self.assertEqual((a.custom, a.is_async, a.timeout_seconds, a.entity_types, a.ai_categories, a.script),
                         (True, True, 600, ["ADDRESS"], ["ENRICHMENT"], "print(1)"))
        self.assertIsNone(a.async_total_timeout_seconds)


class WorkflowPaging(unittest.TestCase):
    def test_follows_page_tokens(self) -> None:
        pages = [
            {"actions": [_action("A", "1")], "nextPageToken": "t2"},
            {"actions": [_action("A", "2")], "nextPageToken": "t3"},
            {"actions": [_action("A", "3")]},
        ]
        wf, adapter, _ = _workflow(pages)
        batch = wf.execute(include_instance_status=False, page_size=1)
        self.assertEqual([c["page_token"] for c in adapter.calls], [None, "t2", "t3"])
        self.assertEqual(len(batch.actions), 3)
        self.assertEqual(batch.provenance["pages"], 3)
        self.assertFalse(batch.truncated)

    def test_truncated_when_max_results_cuts_mid_page(self) -> None:
        wf, adapter, _ = _workflow([{"actions": [_action("A", str(i)) for i in range(5)]}])
        batch = wf.execute(include_instance_status=False, max_results=2)
        self.assertEqual(len(batch.actions), 2)
        self.assertTrue(batch.truncated)
        self.assertEqual(len(adapter.calls), 1)

    def test_truncated_when_max_results_hits_page_boundary_with_more_pages(self) -> None:
        pages = [{"actions": [_action("A", "1"), _action("A", "2")], "nextPageToken": "t2"}]
        wf, adapter, _ = _workflow(pages)
        batch = wf.execute(include_instance_status=False, max_results=2)
        self.assertTrue(batch.truncated)
        self.assertEqual(len(adapter.calls), 1)

    def test_not_truncated_when_exactly_exhausted(self) -> None:
        wf, _, _ = _workflow([{"actions": [_action("A", "1"), _action("A", "2")]}])
        self.assertFalse(wf.execute(include_instance_status=False, max_results=2).truncated)

    def test_runnable_only_keeps_paging_past_filtered_items(self) -> None:
        pages = [
            {"actions": [_action("NoInst", "1"), _action("NoInst", "2")], "nextPageToken": "t2"},
            {"actions": [_action("VirusTotal", "3")]},
        ]
        wf, _, _ = _workflow(pages, [_instance("VirusTotal", "*")])
        batch = wf.execute(runnable_only=True, max_results=1)
        self.assertEqual([a.action_id for a in batch.actions], ["3"])
        self.assertEqual(batch.provenance["actions_fetched"], 3)

    def test_stops_at_max_pages(self) -> None:
        pages = [{"actions": [], "nextPageToken": f"t{i}"} for i in range(ListIntegrationActionsWorkflow.MAX_PAGES)]
        wf, adapter, _ = _workflow(pages)
        batch = wf.execute(include_instance_status=False)
        self.assertEqual(len(adapter.calls), ListIntegrationActionsWorkflow.MAX_PAGES)
        self.assertTrue(batch.truncated)


class CapabilityAndFacade(unittest.TestCase):
    def _engine(self):
        from secops_engine_sdk import SecOpsEngine
        from secops_engine_sdk.engine.registry import WorkflowRegistry

        return SecOpsEngine(adapter=object(), custom_registry=WorkflowRegistry())

    def test_capability_metadata(self) -> None:
        cap = self._engine().registry.get("integration.actions.list")
        self.assertEqual((cap.kind, cap.cardinality, cap.mcp_tool_name, cap.category),
                         ("query", "bounded", "list_integration_actions", "integration"))
        self.assertEqual(list(cap.side_effects), [])

    def test_facade_forwards_all_arguments(self) -> None:
        engine = self._engine()
        recorder = MagicMock()
        engine._wf_cache["_list_integration_actions_wf"] = recorder
        engine.list_integration_actions("VirusTotal", enabled=True, runnable_only=True, environment="Cymbal",
                                        include_script=True, max_results=5)
        kw = recorder.execute.call_args.kwargs
        self.assertEqual(
            (kw["integration_id"], kw["enabled"], kw["runnable_only"], kw["environment"],
             kw["include_script"], kw["max_results"], kw["include_instance_status"]),
            ("VirusTotal", True, True, "Cymbal", True, 5, True),
        )


class CliCommand(unittest.TestCase):
    def _parse(self, argv: List[str]) -> argparse.Namespace:
        from secops_engine_sdk.clients.cli.commands.soar_automation import add_integration_parser

        parser = argparse.ArgumentParser()
        add_integration_parser(parser.add_subparsers(dest="command"))
        return parser.parse_args(argv)

    def test_defaults(self) -> None:
        args = self._parse(["integration", "actions"])
        self.assertEqual((args.integration, args.custom, args.enabled_only, args.runnable_only, args.limit),
                         ("-", None, False, False, 1000))

    def test_dispatch_and_output(self) -> None:
        from secops_engine_sdk.clients.cli.commands import soar_automation as cli

        batch = IntegrationActionBatch(actions=[
            IntegrationAction(name="n1", action_id="1", integration="VirusTotal", display_name="Ping",
                              configured_environments=["*"], has_configured_instance=True, runnable=True),
            IntegrationAction(name="n2", action_id="2", integration="Anomali", display_name="Enrich",
                              configured_environments=[], has_configured_instance=False, runnable=False),
            IntegrationAction(name="n3", action_id="3", integration="VirusTotal", display_name="Old",
                              enabled=False, configured_environments=["*"], has_configured_instance=True,
                              runnable=False),
        ], truncated=True)
        engine = MagicMock()
        engine.list_integration_actions.return_value = batch
        args = self._parse(["integration", "actions", "-i", "VirusTotal", "--enabled-only", "--runnable-only",
                            "-e", "Cymbal", "--name", "Ping", "--limit", "3"])
        out = io.StringIO()
        with patch.object(cli, "make_engine", return_value=engine), redirect_stdout(out):
            cli.run_integration_cli(args)
        kw = engine.list_integration_actions.call_args.kwargs
        self.assertEqual(
            (kw["integration_id"], kw["enabled"], kw["custom"], kw["display_name"], kw["runnable_only"],
             kw["environment"], kw["max_results"]),
            ("VirusTotal", True, None, "Ping", True, "Cymbal", 3),
        )
        text = out.getvalue()
        for expected in ("[RUNNABLE]", "[NO INSTANCE]", "[DISABLED]", "runnable 1 in 'Cymbal'", "raise --limit"):
            self.assertIn(expected, text)


if __name__ == "__main__":
    unittest.main()
