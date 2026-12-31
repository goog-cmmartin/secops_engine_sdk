"""case.remediation_plan.actions.list: plan-ID validation, plan-first 404 behaviour, no paging,
instance-status annotation, convenience properties, deprecated alias, capability metadata and
the `secops case remediation-actions` CLI (including credential masking)."""

import argparse
import io
import json
import unittest
import warnings
from contextlib import redirect_stdout
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

from secops_engine_sdk.adapters._transport import SecOpsApiError
from secops_engine_sdk.engine.domain import IntegrationInstance, RemediationAction, RemediationPlanActionBatch
from secops_engine_sdk.engine.workflows.remediation_plan import (
    ListRemediationPlanActionsWorkflow,
    normalize_plan_id,
)

PLAN = "projects/p/locations/us/instances/i/remediationPlans/1000"


def _raw_action(action_id: str, instance: Optional[str] = "inst-1", **extra: Any) -> Dict[str, Any]:
    raw: Dict[str, Any] = {
        "name": f"{PLAN}/remediationActions/{action_id}",
        "integrationId": "CrowdStrikeFalcon",
        "displayName": f"Action {action_id}",
        "creator": "ACTION_INSTANCE_CREATOR_AI",
        "type": "ACTION_ORIGIN_TYPE_EXISTING",
        "parameters": {"fail If Timeout": "true"},
        "targetEntities": [{"identifier": "HOST-1"}],
    }
    if instance is not None:
        raw["integrationInstance"] = instance
    raw.update(extra)
    return raw


def _instance(identifier: str, configured: bool = True, env: str = "*") -> IntegrationInstance:
    return IntegrationInstance(
        identifier=identifier,
        integration_identifier="CrowdStrikeFalcon",
        display_name=f"CS {identifier}",
        environment=env,
        is_configured=configured,
        is_remote=False,
        is_system_default=False,
    )


class _FakeAdapter:
    def __init__(self, actions: List[Dict[str, Any]], plan: Optional[Dict[str, Any]] = None,
                 plan_error: Optional[Exception] = None):
        self.actions = actions
        self.plan = plan if plan is not None else {
            "name": PLAN, "state": "REMEDIATION_PLAN_STATE_SUGGESTED", "caseId": "25547",
            "alertId": "ALERT_X", "siemAlertId": "de_1", "alertName": "Foothold", "statusDetails": "TP",
            "actions": actions,
        }
        self.plan_error = plan_error
        self.calls: List[tuple] = []

    def get_remediation_plan(self, plan_id: str) -> Dict[str, Any]:
        self.calls.append(("get_plan", plan_id))
        if self.plan_error:
            raise self.plan_error
        return self.plan

    def list_remediation_actions(self, plan_id: str, page_size=None, page_token=None) -> Dict[str, Any]:
        self.calls.append(("list_actions", plan_id, page_size, page_token))
        return {"remediationActions": self.actions, "totalSize": len(self.actions)} if self.actions else {}

    def list_remediation_action_executions(self, plan_id, action_id=None, include_all_executions=False, page_size=None):
        # Added with include_last_execution (default on); not recorded so existing call assertions hold.
        return {}


class _FakeInstances:
    def __init__(self, instances: List[IntegrationInstance], error: Optional[Exception] = None):
        self.instances = instances
        self.error = error
        self.calls = 0

    def execute(self, integration_id=None, environment=None):
        self.calls += 1
        if self.error:
            raise self.error
        return self.instances


def _wf(actions, instances=(), **kw):
    adapter = _FakeAdapter(list(actions), **kw)
    inst = _FakeInstances(list(instances))
    return ListRemediationPlanActionsWorkflow(adapter, instances_workflow=inst), adapter, inst


class PlanIdValidation(unittest.TestCase):
    def test_accepts_ids_and_resource_names(self) -> None:
        for value, expected in ((1000, "1000"), ("1000", "1000"), (" 0042 ", "42"), (PLAN, "1000"), (PLAN + "/", "1000")):
            with self.subTest(value=value):
                if value == PLAN + "/":
                    with self.assertRaises(ValueError):  # trailing slash leaves an empty segment
                        normalize_plan_id(value)
                else:
                    self.assertEqual(normalize_plan_id(value), expected)

    def test_rejects_non_positive_and_non_numeric(self) -> None:
        for value in (0, -3, "abc", "", "1.5", True, None, "remediationPlans/abc"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_plan_id(value)  # type: ignore[arg-type]

    def test_invalid_id_makes_no_api_call(self) -> None:
        wf, adapter, inst = _wf([_raw_action("1")])
        with self.assertRaises(ValueError):
            wf.execute("abc")
        self.assertEqual((adapter.calls, inst.calls), ([], 0))


class WorkflowBehaviour(unittest.TestCase):
    def test_plan_context_and_no_paging_params(self) -> None:
        wf, adapter, _ = _wf([_raw_action("1"), _raw_action("2")], [_instance("inst-1")])
        batch = wf.execute(PLAN)
        self.assertIsInstance(batch, RemediationPlanActionBatch)
        self.assertEqual(adapter.calls, [("get_plan", "1000"), ("list_actions", "1000", None, None)])
        self.assertEqual(
            (batch.plan_id, batch.plan_state, batch.case_id, batch.alert_id, batch.siem_alert_id,
             batch.alert_name, batch.status_details),
            ("1000", "REMEDIATION_PLAN_STATE_SUGGESTED", 25547, "ALERT_X", "de_1", "Foothold", "TP"),
        )
        self.assertEqual(len(batch), 2)
        self.assertEqual(batch.items, batch.actions)
        self.assertEqual(batch.provenance["actions_listed"], 2)
        self.assertEqual(batch.provenance["plan_embedded_action_count"], 2)

    def test_missing_plan_raises_server_404_before_listing(self) -> None:
        wf, adapter, inst = _wf([], plan_error=SecOpsApiError(404, "Entity with ID '999999' was not found."))
        with self.assertRaises(SecOpsApiError) as ctx:
            wf.execute("999999")
        self.assertEqual(ctx.exception.status, 404)
        self.assertEqual(adapter.calls, [("get_plan", "999999")])
        self.assertEqual(inst.calls, 0)

    def test_existing_plan_without_actions_returns_empty_batch(self) -> None:
        plan = {"name": PLAN, "state": "REMEDIATION_PLAN_STATE_ERROR", "statusDetails": "Plan generation failed"}
        wf, _, _ = _wf([], plan=plan)
        batch = wf.execute(1000)
        self.assertEqual(batch.actions, [])
        self.assertEqual(batch.plan_state, "REMEDIATION_PLAN_STATE_ERROR")
        self.assertEqual(batch.status_details, "Plan generation failed")

    def test_instance_annotation(self) -> None:
        actions = [
            _raw_action("1", instance="inst-ready"),
            _raw_action("2", instance="inst-off"),
            _raw_action("3", instance="inst-gone"),
            _raw_action("4", instance=None, type="ACTION_ORIGIN_TYPE_GENERATED"),
            _raw_action("5", instance="projects/p/integrations/CS/integrationInstances/inst-ready"),
        ]
        instances = [_instance("inst-ready", env="Cymbal"), _instance("inst-off", configured=False)]
        wf, _, inst = _wf(actions, instances)
        by_id = {a.action_id: a for a in wf.execute(1000).actions}
        self.assertEqual(inst.calls, 1)
        a1 = by_id["1"]
        self.assertEqual((a1.instance_found, a1.instance_configured, a1.instance_environment, a1.runnable,
                          a1.instance_display_name), (True, True, "Cymbal", True, "CS inst-ready"))
        self.assertEqual((by_id["2"].instance_found, by_id["2"].instance_configured, by_id["2"].runnable),
                         (True, False, False))
        self.assertEqual((by_id["3"].instance_found, by_id["3"].instance_configured, by_id["3"].runnable,
                          by_id["3"].instance_environment), (False, False, False, None))
        self.assertEqual((by_id["4"].instance_found, by_id["4"].runnable), (None, None))
        self.assertTrue(by_id["5"].runnable)  # resource-name reference resolves to the same instance

    def test_instance_status_off(self) -> None:
        wf, adapter, inst = _wf([_raw_action("1")])
        batch = wf.execute(1000, include_instance_status=False)
        self.assertEqual(inst.calls, 0)
        self.assertFalse(batch.instance_status_included)
        self.assertIsNone(batch.actions[0].runnable)
        self.assertIsNone(batch.provenance["integration_instances_seen"])

    def test_instance_errors_propagate(self) -> None:
        adapter = _FakeAdapter([_raw_action("1")])
        wf = ListRemediationPlanActionsWorkflow(adapter, instances_workflow=_FakeInstances([], RuntimeError("403")))
        with self.assertRaises(RuntimeError):
            wf.execute(1000)

    def test_rejects_malformed_actions_field(self) -> None:
        adapter = _FakeAdapter([])
        adapter.list_remediation_actions = lambda plan_id, **kw: {"remediationActions": {"x": 1}}  # type: ignore[method-assign]
        with self.assertRaises(ValueError):
            ListRemediationPlanActionsWorkflow(adapter, instances_workflow=_FakeInstances([])).execute(1000)


class ActionProperties(unittest.TestCase):
    def test_status_risk_and_target_details(self) -> None:
        a = RemediationAction(
            name="n", action_id="1",
            additional_data={"action_status": "Planned", "target_entities_details": [
                {"entity_identifier": "HOST-1", "entity_type": "HOSTNAME"}, "junk"]},
            metadata={"impact_analysis": {"final_risk_score": "Unknown"}},
        )
        self.assertEqual((a.status, a.final_risk_score), ("Planned", "Unknown"))
        self.assertEqual(a.target_entity_details, [{"entity_identifier": "HOST-1", "entity_type": "HOSTNAME"}])
        empty = RemediationAction(name="n", action_id="2", metadata={"impact_analysis": "bad"})
        self.assertEqual((empty.status, empty.final_risk_score, empty.target_entity_details), (None, None, []))


def _engine():
    from secops_engine_sdk import SecOpsEngine
    from secops_engine_sdk.engine.registry import WorkflowRegistry

    return SecOpsEngine(adapter=object(), custom_registry=WorkflowRegistry())


class FacadeAndCapability(unittest.TestCase):
    def test_capability_metadata(self) -> None:
        cap = _engine().registry.get("case.remediation_plan.actions.list")
        self.assertEqual((cap.kind, cap.mcp_tool_name, cap.category), ("query", "list_remediation_plan_actions", "case"))
        self.assertEqual(list(cap.side_effects), [])

    def test_facade_forwards(self) -> None:
        engine = _engine()
        recorder = MagicMock()
        engine._wf_cache["_list_remediation_plan_actions_wf"] = recorder
        engine.list_remediation_plan_actions("1000", include_instance_status=False)
        self.assertEqual(recorder.execute.call_args.kwargs, {"plan_id": "1000", "include_instance_status": False,
                                                              "include_last_execution": True})

    def test_deprecated_alias_returns_list_and_warns_on_paging_args(self) -> None:
        engine = _engine()
        recorder = MagicMock()
        recorder.execute.return_value = RemediationPlanActionBatch(
            actions=[RemediationAction(name="n", action_id="1")], plan_id="1000")
        engine._wf_cache["_list_remediation_plan_actions_wf"] = recorder
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            self.assertEqual([a.action_id for a in engine.list_remediation_actions(1000)], ["1"])
            self.assertEqual(caught, [])
            engine.list_remediation_actions(1000, page_size=1)
        self.assertEqual([w.category for w in caught], [DeprecationWarning])
        self.assertFalse(recorder.execute.call_args.kwargs["include_instance_status"])


class CliCommand(unittest.TestCase):
    def _run(self, argv: List[str], batch: RemediationPlanActionBatch) -> str:
        from secops_engine_sdk.clients.cli.commands import cases as cli

        parser = argparse.ArgumentParser()
        cli.add_case_parser(parser.add_subparsers(dest="command"))
        args = parser.parse_args(argv)
        engine = MagicMock()
        engine.list_remediation_plan_actions.return_value = batch
        out = io.StringIO()
        with patch.object(cli, "make_engine", return_value=engine), redirect_stdout(out):
            cli.run_case_cli(args)
        self._kwargs = engine.list_remediation_plan_actions.call_args
        return out.getvalue()

    def _batch(self) -> RemediationPlanActionBatch:
        params = {"password": "Sup3r!", "change Password At Next Login": "true", "api_token": "abc",
                  "email Address": "user@example.com"}
        return RemediationPlanActionBatch(plan_id="1000", case_id=25547, actions=[
            RemediationAction(name="n1", action_id="1", display_name="Update User", integration_id="GSuite",
                              creator="ACTION_INSTANCE_CREATOR_AI", parameters=params, instance_found=True,
                              instance_configured=True, instance_environment="*", runnable=True,
                              additional_data={"action_status": "Planned"}),
            RemediationAction(name="n2", action_id="2", display_name="Custom", integration_id="X",
                              creator="ACTION_INSTANCE_CREATOR_USER", type="ACTION_ORIGIN_TYPE_GENERATED"),
            RemediationAction(name="n3", action_id="3", display_name="Gone", integration_id="Y",
                              creator="ACTION_INSTANCE_CREATOR_AI", instance_found=False, instance_configured=False,
                              runnable=False),
            RemediationAction(name="n4", action_id="4", display_name="Off", integration_id="Z",
                              creator="ACTION_INSTANCE_CREATOR_AI", instance_found=True, instance_configured=False,
                              runnable=False),
        ])

    def test_text_output_badges_and_masking(self) -> None:
        text = self._run(["case", "remediation-actions", "1000"], self._batch())
        self.assertEqual(self._kwargs.args, ("1000",))
        self.assertTrue(self._kwargs.kwargs["include_instance_status"])
        for expected in ("[AI] [CONFIGURED env=*]", "[ANALYST][GENERATED] [NO INSTANCE REF]", "[INSTANCE MISSING]",
                         "[UNCONFIGURED]", "status: Planned", "'password': '[MASKED]'", "'api_token': '[MASKED]'",
                         "'change Password At Next Login': 'true'", "user@example.com"):
            self.assertIn(expected, text)
        self.assertNotIn("Sup3r!", text)

    def test_json_masks_by_default_and_show_secrets_reveals(self) -> None:
        rows = json.loads(self._run(["case", "remediation-actions", "1000", "--json"], self._batch()))
        self.assertEqual(rows[0]["parameters"]["password"], "[MASKED]")
        self.assertEqual(rows[0]["status"], "Planned")
        self.assertNotIn("raw", rows[0])
        shown = self._run(["case", "remediation-actions", "1000", "--json", "--show-secrets"], self._batch())
        self.assertIn("Sup3r!", shown)

    def test_no_instance_status_flag(self) -> None:
        batch = self._batch()
        batch.instance_status_included = False
        text = self._run(["case", "remediation-actions", "1000", "--no-instance-status"], batch)
        self.assertFalse(self._kwargs.kwargs["include_instance_status"])
        self.assertNotIn("[CONFIGURED", text)


if __name__ == "__main__":
    unittest.main()
