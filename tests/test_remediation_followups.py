"""Remediation follow-ups: latest execution per plan action (the real outcome, since
``runnable`` only reflects the instances API), and credential redaction before agent tools
return results to an LLM (REMa action parameters carry generated passwords)."""

import argparse
import io
import unittest
from contextlib import redirect_stdout
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

from secops_engine_sdk.engine.agent_tools import build_capability_tool
from secops_engine_sdk.engine.domain import RemediationAction, RemediationPlanActionBatch
from secops_engine_sdk.engine.sanitizer import (
    MASK,
    is_secret_param_name,
    redact_for_agent,
    redact_secret_params,
    sanitize_data,
)
from secops_engine_sdk.engine.workflows.remediation_plan import ListRemediationPlanActionsWorkflow

PLAN = "projects/123/locations/us/instances/c/remediationPlans/10327"


def _exec(action_id: str, run: int, state: str, message: str) -> Dict[str, Any]:
    return {"name": f"{PLAN}/remediationActions/{action_id}/remediationActionExecutions/{run}",
            "remediationPlanExecution": f"{PLAN}/remediationPlanExecutions/{run}",
            "state": f"REMEDIATION_ACTION_EXECUTION_STATE_{state}", "actionResult": {"status": 0, "message": message}}


class Adapter:
    def __init__(self, executions: List[Dict[str, Any]]) -> None:
        self.executions = executions
        self.calls: List[tuple] = []

    def get_remediation_plan(self, pid):
        return {"name": PLAN, "state": "REMEDIATION_PLAN_STATE_SUGGESTED", "caseId": 28705}

    def list_remediation_actions(self, plan_id, page_size=None, page_token=None):
        return {"remediationActions": [{"name": f"{PLAN}/remediationActions/{a}", "integrationId": "AzureActiveDirectory",
                                        "displayName": n, "parameters": {"password": "Gen3rated!"} if a == "17016" else {}}
                                       for a, n in (("17014", "Disable Account"), ("17015", "Revoke User Session"),
                                                    ("17016", "Reset User Password"))]}

    def list_remediation_action_executions(self, plan_id, action_id=None, include_all_executions=False, page_size=None):
        self.calls.append(("executions", plan_id, action_id, include_all_executions, page_size))
        return {"remediationActionExecutions": self.executions}


class LastExecution(unittest.TestCase):
    def test_latest_run_per_action(self) -> None:
        ad = Adapter([_exec("17015", 1, "FAILURE", "old"), _exec("17015", 12, "FAILURE",
                      "Execution failed: Integration 'AzureActiveDirectory' is not configured for the environment."),
                      _exec("17014", 3, "SUCCESS", "done")])
        batch = ListRemediationPlanActionsWorkflow(ad, instances_workflow=MagicMock()).execute(
            10327, include_instance_status=False)
        by = {a.action_id: a for a in batch.actions}
        self.assertEqual(by["17015"].last_execution_state, "REMEDIATION_ACTION_EXECUTION_STATE_FAILURE")
        self.assertIn("not configured for the environment", by["17015"].last_execution_message)
        self.assertEqual(by["17014"].last_execution_message, "done")
        self.assertIsNone(by["17016"].last_execution_state)  # never ran
        self.assertEqual(ad.calls, [("executions", "10327", None, False, 1000)])
        self.assertEqual(batch.provenance["executions_seen"], 3)

    def test_opt_out_makes_no_call(self) -> None:
        ad = Adapter([_exec("17015", 1, "FAILURE", "x")])
        batch = ListRemediationPlanActionsWorkflow(ad, instances_workflow=MagicMock()).execute(
            10327, include_instance_status=False, include_last_execution=False)
        self.assertEqual(ad.calls, [])
        self.assertTrue(all(a.last_execution_state is None for a in batch.actions))

    def test_errors_propagate(self) -> None:
        ad = Adapter([])
        ad.list_remediation_action_executions = MagicMock(side_effect=RuntimeError("HTTP 503"))  # type: ignore[method-assign]
        with self.assertRaises(RuntimeError):
            ListRemediationPlanActionsWorkflow(ad, instances_workflow=MagicMock()).execute(10327, include_instance_status=False)

    def test_cli_shows_last_run_and_configured_badge(self) -> None:
        from secops_engine_sdk.clients.cli.commands import cases as cli

        act = RemediationAction(name=f"{PLAN}/remediationActions/17015", action_id="17015", integration_id="AzureActiveDirectory",
                                display_name="Revoke User Session", integration_instance="i1", instance_found=True,
                                instance_configured=True, instance_environment="Cymbal Group HQ", runnable=True,
                                last_execution_state="REMEDIATION_ACTION_EXECUTION_STATE_FAILURE",
                                last_execution_message="Integration 'AzureActiveDirectory' is not configured for the environment.")
        batch = RemediationPlanActionBatch(actions=[act], plan_id="10327", instance_status_included=True)
        parser = argparse.ArgumentParser()
        cli.add_case_parser(parser.add_subparsers(dest="command"))
        engine = MagicMock()
        engine.list_remediation_plan_actions.return_value = batch
        out = io.StringIO()
        with patch.object(cli, "make_engine", return_value=engine), redirect_stdout(out):
            cli.run_case_cli(parser.parse_args(["case", "remediation-actions", "10327"]))
        text = out.getvalue()
        self.assertIn("[CONFIGURED env=Cymbal Group HQ]", text)
        self.assertNotIn("READY", text)
        self.assertIn("Last run: FAILURE - Integration 'AzureActiveDirectory' is not configured", text)
        self.assertEqual(engine.list_remediation_plan_actions.call_args.kwargs,
                         {"include_instance_status": True, "include_last_execution": True})
        with patch.object(cli, "make_engine", return_value=engine), redirect_stdout(io.StringIO()):
            cli.run_case_cli(parser.parse_args(["case", "remediation-actions", "10327", "--no-last-run"]))
        self.assertFalse(engine.list_remediation_plan_actions.call_args.kwargs["include_last_execution"])


class Redaction(unittest.TestCase):
    def test_param_name_rule(self) -> None:
        for name in ("password", "New Password", "api_token", "Client-Secret", "privateKey", "Credentials"):
            self.assertTrue(is_secret_param_name(name), name)
        for name in ("change Password At Next Login", "email Address", "Hide Disabled Users", "page_token_count"):
            self.assertFalse(is_secret_param_name(name), name)
        self.assertEqual(redact_secret_params({"password": "x", "password_hint": "", "email": "a@b"}),
                         {"password": MASK, "password_hint": "", "email": "a@b"})
        self.assertEqual(redact_secret_params(["not", "a", "dict"]), ["not", "a", "dict"])

    def test_sanitize_data_keys(self) -> None:
        out = sanitize_data({"password": "p", "Secret": "s", "nextPageToken": "keep", "text": "Bearer abc.def"})
        self.assertEqual((out["password"], out["Secret"], out["nextPageToken"]),
                         ("[REDACTED_SECRET]", "[REDACTED_SECRET]", "keep"))
        self.assertEqual(out["text"], "Bearer [REDACTED_TOKEN]")

    def test_redact_for_agent_nested_parameters(self) -> None:
        payload = {"actions": [{"display_name": "Reset User Password",
                                "parameters": {"New Password": "Gen3rated!", "change Password At Next Login": "true"},
                                "raw": {"parameters": {"New Password": "Gen3rated!"}}}],
                   "next_page_token": "t1"}
        out = redact_for_agent(payload)
        self.assertEqual(out["actions"][0]["parameters"], {"New Password": MASK, "change Password At Next Login": "true"})
        self.assertEqual(out["actions"][0]["raw"]["parameters"], {"New Password": MASK})
        self.assertEqual(out["next_page_token"], "t1")
        self.assertEqual(payload["actions"][0]["parameters"]["New Password"], "Gen3rated!")  # input untouched

    def test_capability_tool_output_is_redacted(self) -> None:
        engine = MagicMock()
        cap = MagicMock(capability_id="case.remediation_plan.get", kind="query", mcp_tool_name="get_remediation_plan",
                        description="d")

        def handler(plan_id: str) -> Dict[str, Any]:
            return {"plan_id": plan_id, "actions": [{"parameters": {"password": "Gen3rated!"}}]}

        cap.handler = handler
        tool = build_capability_tool(engine, cap, enforce_agent_policy=False)
        self.assertIn(tool(plan_id="1000")["actions"][0]["parameters"]["password"], (MASK, "[REDACTED_SECRET]"))

    def test_adk_payload_guard_redacts(self) -> None:
        from secops_engine_sdk.agents.core.base_adk_agent import _sanitize_tool_payload

        out = _sanitize_tool_payload({"actions": [{"parameters": {"password": "Gen3rated!", "New Password": "x"}}]})
        self.assertIn(out["actions"][0]["parameters"]["password"], (MASK, "[REDACTED_SECRET]"))
        self.assertEqual(out["actions"][0]["parameters"]["New Password"], MASK)


if __name__ == "__main__":
    unittest.main()
