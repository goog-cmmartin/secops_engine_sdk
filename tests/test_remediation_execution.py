"""Remediation Agent writes and reads: generate (existing vs new plan, wait, triage guard),
execute (explicit action list, plan membership, duplicates, state, re-run guard, read-back),
add analyst actions (instance resolution, run-on-add), execution records, the unfiltered plan
list warning, adapter request shapes, capability metadata and CLI. The fake models behaviour
verified live 2026-12-31 (body {"actions": [{"action": {...}}]}; no actions = whole plan)."""

import argparse
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

from secops_engine_sdk.adapters import GoogleSecOpsAdapter
from secops_engine_sdk.engine.domain import (
    RemediationActionExecution,
    RemediationExecuteResult,
    RemediationPlanExecution,
    RemediationPlanGenerateResult,
)
from secops_engine_sdk.engine.workflows.remediation_execution import (
    AddRemediationActionsWorkflow,
    ExecuteRemediationPlanWorkflow,
    GenerateRemediationPlanWorkflow,
    ListRemediationActionExecutionsWorkflow,
)
from secops_engine_sdk.engine.workflows.remediation_plan import ListRemediationPlansWorkflow, parse_remediation_plan

INST = "projects/123/locations/us/instances/cust"
DE = "de_bc2c54ce-9fd2-93f9-0293-0162b0b72691"
SOAR_ID = "AZURE ADMIN APP CONSENT_GCHRONICLE_DE_BC2C54CE-9FD2-93F9-0293-0162B0B72691__GCTI_FINDING"


def _action(pid: str, aid: str, integ: str, name: str, creator: str = "ACTION_INSTANCE_CREATOR_AI") -> Dict[str, Any]:
    return {"name": f"{INST}/remediationPlans/{pid}/remediationActions/{aid}", "integrationId": integ,
            "displayName": name, "creator": creator, "integrationInstance": "inst-" + integ}


class FakeAdapter:
    def __init__(self, state: str = "REMEDIATION_PLAN_STATE_SUGGESTED", executed: bool = False,
                 investigation_status: str = "STATUS_COMPLETED_SUCCESS", existing_plan: bool = False) -> None:
        self.calls: List[tuple] = []
        self.plans: Dict[str, Dict[str, Any]] = {"10327": {
            "name": f"{INST}/remediationPlans/10327", "state": state, "siemAlertId": DE, "caseId": 28705,
            "actions": [_action("10327", "17014", "AzureActiveDirectory", "Disable Account"),
                        _action("10327", "17015", "AzureActiveDirectory", "Revoke User Session")]}}
        if executed:
            self.plans["10327"]["latestExecution"] = {"state": "REMEDIATION_PLAN_EXECUTION_STATE_ERROR", "summary": "x"}
        self.existing_plan = existing_plan
        self.investigation_status = investigation_status
        self.executions: List[Dict[str, Any]] = []
        self.run_no = 0
        self.next_action = 17030
        self.polls = 0

    def get_alert_latest_investigation(self, alert_id):
        return {"status": self.investigation_status}

    def list_remediation_plans(self, case_id=None, filter=None, page_size=None, page_token=None):
        self.calls.append(("list", filter))
        return {"remediationPlans": [self.plans["10327"]] if self.existing_plan else []}

    def generate_remediation_plan(self, siem_alert_id):
        self.calls.append(("generate", siem_alert_id))
        if self.existing_plan:
            return self.plans["10327"]
        self.plans["10333"] = {"name": f"{INST}/remediationPlans/10333", "state": "REMEDIATION_PLAN_STATE_INITIALIZED",
                               "siemAlertId": siem_alert_id, "triggerType": "REMEDIATION_PLAN_TRIGGER_TYPE_MANUAL"}
        return self.plans["10333"]

    def get_remediation_plan(self, plan_id):
        self.calls.append(("get", plan_id))
        if plan_id == "10333":
            self.polls += 1
            if self.polls >= 3:
                self.plans["10333"].update(state="REMEDIATION_PLAN_STATE_SUGGESTED",
                                           actions=[_action("10333", "17024", "GoogleCloudIAM", "Rotate Service Account Keys")])
        return dict(self.plans[plan_id])

    def execute_remediation_plan(self, plan_id, actions):
        self.calls.append(("execute", plan_id, actions))
        self.run_no += 1
        plan = self.plans[plan_id]
        for a in actions:
            if "name" in a:
                aid = a["name"].rsplit("/", 1)[-1]
            else:
                aid = str(self.next_action)
                self.next_action += 1
                plan["actions"].append(_action(plan_id, aid, a["integrationId"], a["displayName"],
                                               "ACTION_INSTANCE_CREATOR_USER"))
            self.executions.append({
                "name": f"{plan['name']}/remediationActions/{aid}/remediationActionExecutions/{len(self.executions) + 1}",
                "remediationPlanExecution": f"{plan['name']}/remediationPlanExecutions/{self.run_no}",
                "state": "REMEDIATION_ACTION_EXECUTION_STATE_FAILURE",
                "actionResult": {"status": 0, "message": "Integration is not configured for the environment."}})
        plan["latestExecution"] = {"state": "REMEDIATION_PLAN_EXECUTION_STATE_ERROR", "actionsCount": len(plan["actions"]),
                                   "failureActionsCount": len(actions), "summary": "failed"}
        return dict(plan)

    def list_remediation_action_executions(self, plan_id, action_id=None, include_all_executions=False, page_size=None):
        self.calls.append(("executions", plan_id, action_id, include_all_executions))
        recs = [x for x in self.executions if not action_id or f"/remediationActions/{action_id}/" in x["name"]]
        return {"remediationActionExecutions": recs}


def _instances(*items):
    return SimpleNamespace(execute=lambda: [SimpleNamespace(identifier=i, integration_identifier=g, is_configured=c)
                                            for i, g, c in items])


class FakeClock:
    def __init__(self) -> None:
        self.t = 0.0

    def now(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.t += s


class Generate(unittest.TestCase):
    def test_existing_plan_returned_not_new(self) -> None:
        ad = FakeAdapter(existing_plan=True)
        res = GenerateRemediationPlanWorkflow(ad).execute(SOAR_ID, wait=True)
        self.assertIsInstance(res, RemediationPlanGenerateResult)
        self.assertEqual((res.alert_id, res.plan.plan_id, res.started_new, res.waited), (DE, "10327", False, False))
        self.assertIn("existing active plan 10327", res.warnings[0])

    def test_new_plan_wait_until_suggested(self) -> None:
        ad, clock = FakeAdapter(), FakeClock()
        res = GenerateRemediationPlanWorkflow(ad, sleep=clock.sleep, clock=clock.now).execute(DE, wait=True, poll_s=15)
        self.assertEqual((res.plan.plan_id, res.started_new, res.plan.state, res.waited, res.timed_out),
                         ("10333", True, "REMEDIATION_PLAN_STATE_SUGGESTED", True, False))
        self.assertEqual([a.action_id for a in res.plan.actions], ["17024"])
        self.assertEqual(clock.t, 45)

    def test_no_wait_and_timeout(self) -> None:
        res = GenerateRemediationPlanWorkflow(FakeAdapter()).execute(DE)
        self.assertEqual((res.plan.state, res.waited), ("REMEDIATION_PLAN_STATE_INITIALIZED", False))
        clock = FakeClock()
        res = GenerateRemediationPlanWorkflow(FakeAdapter(), sleep=clock.sleep, clock=clock.now).execute(
            DE, wait=True, timeout_s=20, poll_s=15)
        self.assertTrue(res.timed_out)

    def test_refused_while_triage_runs(self) -> None:
        ad = FakeAdapter(investigation_status="STATUS_IN_PROGRESS")
        with self.assertRaises(ValueError):
            GenerateRemediationPlanWorkflow(ad).execute(DE)
        self.assertFalse([c for c in ad.calls if c[0] == "generate"])


class Execute(unittest.TestCase):
    def test_runs_only_listed_actions_by_name(self) -> None:
        ad = FakeAdapter()
        res = ExecuteRemediationPlanWorkflow(ad).execute(10327, ["17015"], confirm=True)
        sent = [c for c in ad.calls if c[0] == "execute"][0][2]
        self.assertEqual(sent, [{"name": f"{INST}/remediationPlans/10327/remediationActions/17015"}])
        self.assertIsInstance(res, RemediationExecuteResult)
        self.assertEqual(res.action_ids, ["17015"])
        self.assertEqual([x.action_id for x in res.action_executions], ["17015"])
        self.assertEqual(res.execution.state, "REMEDIATION_PLAN_EXECUTION_STATE_ERROR")
        self.assertTrue(any("not configured" in w for w in res.warnings))

    def test_guards_before_any_execute(self) -> None:
        cases = [
            (dict(action_ids=[]), "at least one action", FakeAdapter()),
            (dict(action_ids=["17015", "17015"]), "Duplicate", FakeAdapter()),
            (dict(action_ids=["17015"], confirm=False), "confirm=True", FakeAdapter()),
            (dict(action_ids=["99"]), "not in plan 10327", FakeAdapter()),
            (dict(action_ids=["abc"]), "positive integer", FakeAdapter()),
            (dict(action_ids=["17015"]), "only REMEDIATION_PLAN_STATE_SUGGESTED",
             FakeAdapter(state="REMEDIATION_PLAN_STATE_ERROR")),
            (dict(action_ids=["17015"]), "allow_rerun=True", FakeAdapter(executed=True)),
        ]
        for kwargs, text, ad in cases:
            kwargs = {"confirm": True, **kwargs}
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError) as ctx:
                    ExecuteRemediationPlanWorkflow(ad).execute(10327, **kwargs)
                self.assertIn(text, str(ctx.exception))
                self.assertFalse([c for c in ad.calls if c[0] == "execute"])

    def test_rerun_allowed_and_latest_run_only(self) -> None:
        ad = FakeAdapter()
        ExecuteRemediationPlanWorkflow(ad).execute(10327, ["17014"], confirm=True)
        res = ExecuteRemediationPlanWorkflow(ad).execute(10327, ["17014"], confirm=True, allow_rerun=True)
        self.assertEqual([(x.plan_execution_id, x.action_id) for x in res.action_executions], [("2", "17014")])


class Add(unittest.TestCase):
    def test_adds_and_runs_with_resolved_instance(self) -> None:
        ad = FakeAdapter()
        wf = AddRemediationActionsWorkflow(ad, instances_workflow=_instances(("g1", "GoogleCloudIAM", True)))
        res = wf.execute(10327, [{"integration": "googlecloudiam", "action": "Disable Service Account",
                                  "entities": ["sa@x"], "parameters": {"Force": True}}], confirm=True)
        sent = [c for c in ad.calls if c[0] == "execute"][0][2][0]
        self.assertEqual({k: sent[k] for k in ("integrationId", "displayName", "integrationInstance", "targetEntities",
                                               "parameters")},
                         {"integrationId": "googlecloudiam", "displayName": "Disable Service Account",
                          "integrationInstance": "g1", "targetEntities": [{"identifier": "sa@x"}],
                          "parameters": {"Force": "true"}})
        self.assertNotIn("name", sent)
        self.assertEqual([(a.action_id, a.creator) for a in res.added_actions], [("17030", "ACTION_INSTANCE_CREATOR_USER")])
        self.assertEqual([x.action_id for x in res.action_executions], ["17030"])

    def test_instance_rules(self) -> None:
        cases = [
            (_instances(("a1", "AzureActiveDirectory", False)), {}, "no configured instance"),
            (_instances(("g1", "GoogleCloudIAM", True), ("g2", "GoogleCloudIAM", True)), {}, "pass 'instance'"),
            (_instances(("g1", "GoogleCloudIAM", True)), {"instance": "zzz"}, "is not an instance of"),
            (_instances(("g1", "GoogleCloudIAM", False)), {"instance": "g1"}, "is not configured"),
        ]
        for inst, extra, text in cases:
            ad = FakeAdapter()
            integ = "AzureActiveDirectory" if "no configured" in text else "GoogleCloudIAM"
            with self.subTest(text=text):
                with self.assertRaises(ValueError) as ctx:
                    AddRemediationActionsWorkflow(ad, instances_workflow=inst).execute(
                        10327, [{"integration": integ, "action": "X", **extra}], confirm=True)
                self.assertIn(text, str(ctx.exception))
                self.assertFalse([c for c in ad.calls if c[0] == "execute"])

    def test_confirm_and_shape_required(self) -> None:
        wf = AddRemediationActionsWorkflow(FakeAdapter(), instances_workflow=_instances())
        for actions, confirm in (([], True), ([{"integration": "G", "action": "X"}], False), ([{"action": "X"}], True)):
            with self.subTest(actions=actions, confirm=confirm), self.assertRaises(ValueError):
                wf.execute(10327, actions, confirm=confirm)


class ExecutionsAndList(unittest.TestCase):
    def test_executions_sorted_and_parsed(self) -> None:
        ad = FakeAdapter()
        ExecuteRemediationPlanWorkflow(ad).execute(10327, ["17015", "17014"], confirm=True)
        recs = ListRemediationActionExecutionsWorkflow(ad).execute("10327", include_all_executions=True)
        self.assertTrue(all(isinstance(r, RemediationActionExecution) for r in recs))
        self.assertEqual([(r.plan_execution_id, r.action_id) for r in recs], [("1", "17014"), ("1", "17015")])
        self.assertEqual(recs[0].message, "Integration is not configured for the environment.")
        ListRemediationActionExecutionsWorkflow(ad).execute(10327, action_id=17015)
        self.assertEqual(ad.calls[-1], ("executions", "10327", "17015", False))

    def test_unfiltered_plan_list_warns(self) -> None:
        ad = MagicMock()
        ad.list_remediation_plans.return_value = {"remediationPlans": [{"name": "p/remediationPlans/1"}]}
        self.assertTrue(ListRemediationPlansWorkflow(ad).execute().warnings)
        self.assertFalse(ListRemediationPlansWorkflow(ad).execute(case_id=28705).warnings)
        self.assertFalse(ListRemediationPlansWorkflow(ad).execute(filter='siemAlertId = "de_x"').warnings)

    def test_latest_execution_parsed(self) -> None:
        plan = parse_remediation_plan({"name": "x/remediationPlans/5", "latestExecution": {
            "state": "REMEDIATION_PLAN_EXECUTION_STATE_ERROR", "actionsCount": 3, "failureActionsCount": "3"}})
        self.assertIsInstance(plan.latest_execution, RemediationPlanExecution)
        self.assertEqual((plan.latest_execution.actions_count, plan.latest_execution.failure_actions_count), (3, 3))
        self.assertIsNone(parse_remediation_plan({"name": "x/remediationPlans/6"}).latest_execution)


class AdapterRequests(unittest.TestCase):
    def _ad(self) -> GoogleSecOpsAdapter:
        ad = GoogleSecOpsAdapter.__new__(GoogleSecOpsAdapter)
        ad.project_number, ad.project_id, ad.location, ad.customer_id = "123", "p", "us", "cust"
        ad._request = MagicMock(return_value={"name": "x"})
        return ad

    def test_shapes(self) -> None:
        ad = self._ad()
        base = f"/v1alpha/{INST}/remediationPlans"
        ad.generate_remediation_plan(DE)
        self.assertEqual((ad._request.call_args.args, ad._request.call_args.kwargs["body"]),
                         (("POST", f"{base}:generate"), {"siemAlertId": DE}))
        ad.execute_remediation_plan("10327", [{"name": "n1"}])
        self.assertEqual((ad._request.call_args.args, ad._request.call_args.kwargs["body"]),
                         (("POST", f"{base}/10327:execute"), {"actions": [{"action": {"name": "n1"}}]}))
        ad.list_remediation_action_executions("10327", include_all_executions=True, page_size=1000)
        self.assertEqual((ad._request.call_args.args, ad._request.call_args.kwargs["params"]),
                         (("GET", f"{base}/10327/remediationActions/-/remediationActionExecutions"),
                          {"includeAllExecutions": True, "pageSize": 1000}))
        ad.list_remediation_action_executions("10327", action_id="17015")
        self.assertEqual(ad._request.call_args.args[1], f"{base}/10327/remediationActions/17015/remediationActionExecutions")

    def test_empty_action_list_refused(self) -> None:
        ad = self._ad()
        with self.assertRaises(ValueError) as ctx:
            ad.execute_remediation_plan("10327", [])
        self.assertIn("runs every action", str(ctx.exception))
        ad._request.assert_not_called()


def _engine():
    from secops_engine_sdk import SecOpsEngine
    from secops_engine_sdk.engine.registry import WorkflowRegistry

    return SecOpsEngine(adapter=object(), custom_registry=WorkflowRegistry())


class Capabilities(unittest.TestCase):
    def test_metadata_and_agent_exclusion(self) -> None:
        engine = _engine()
        writes = {"alert.remediation_plan.generate": "generate_remediation_plan",
                  "case.remediation_plan.execute": "execute_remediation_plan",
                  "case.remediation_plan.actions.add": "add_remediation_plan_actions"}
        for cap_id, mcp in writes.items():
            cap = engine.registry.get(cap_id)
            with self.subTest(cap_id=cap_id):
                self.assertEqual((cap.kind, cap.mcp_tool_name), ("primitive", mcp))
                self.assertTrue(cap.side_effects)
        read = engine.registry.get("case.remediation_plan.executions.list")
        self.assertEqual((read.kind, read.side_effects), ("query", []))
        from secops_engine_sdk.engine.agent_tools import build_registry_toolset

        names = {getattr(t, "__name__", "") for t in build_registry_toolset(engine)}
        self.assertFalse(names & {"generate_remediation_plan", "execute_remediation_plan", "add_remediation_actions"})

    def test_facade_forwards(self) -> None:
        engine = _engine()
        for key, call, expected in (
            ("_execute_remediation_plan_wf", lambda: engine.execute_remediation_plan(1, [2], confirm=True),
             {"plan_id": 1, "action_ids": [2], "confirm": True, "allow_rerun": False}),
            ("_add_remediation_actions_wf", lambda: engine.add_remediation_actions(1, [{"a": 1}], confirm=True),
             {"plan_id": 1, "actions": [{"a": 1}], "confirm": True}),
            ("_generate_remediation_plan_wf", lambda: engine.generate_remediation_plan(DE, wait=True),
             {"alert": DE, "wait": True, "timeout_s": 900.0}),
        ):
            rec = MagicMock()
            engine._wf_cache[key] = rec
            call()
            self.assertEqual(rec.execute.call_args.kwargs, expected)


class Cli(unittest.TestCase):
    def _run(self, argv: List[str], method: str, result: Any = None, error: Optional[Exception] = None):
        from secops_engine_sdk.clients.cli.commands import cases as cli

        parser = argparse.ArgumentParser()
        cli.add_case_parser(parser.add_subparsers(dest="command"))
        args = parser.parse_args(argv)
        engine = MagicMock()
        getattr(engine, method).return_value = result
        if error:
            getattr(engine, method).side_effect = error
        out, err = io.StringIO(), io.StringIO()
        with patch.object(cli, "make_engine", return_value=engine), redirect_stdout(out), redirect_stderr(err):
            cli.run_case_cli(args)
        return out.getvalue(), err.getvalue(), getattr(engine, method)

    def test_execute(self) -> None:
        res = RemediationExecuteResult(plan_id="10327", action_ids=["17015"],
                                       execution=RemediationPlanExecution(state="ERROR", actions_count=3,
                                                                          failure_actions_count=1),
                                       action_executions=[RemediationActionExecution(
                                           name="n", execution_id="12", action_id="17015", plan_execution_id="12",
                                           state="REMEDIATION_ACTION_EXECUTION_STATE_FAILURE", message="not configured")],
                                       warnings=["Action 17015 ended FAILURE"])
        text, err, m = self._run(["case", "remediation-execute", "10327", "17015", "--yes"], "execute_remediation_plan", res)
        self.assertEqual(m.call_args.args, ("10327", ["17015"]))
        self.assertEqual(m.call_args.kwargs, {"confirm": True, "allow_rerun": False})
        self.assertIn("action 17015: FAILURE | not configured", text)
        self.assertIn("ended FAILURE", err)

    def test_add_and_generate_and_errors(self) -> None:
        res = RemediationExecuteResult(plan_id="10327")
        _, _, m = self._run(["case", "remediation-add", "10327", "--integration", "GoogleCloudIAM", "--action", "Disable",
                             "--entity", "sa@x", "--param", "Force=true", "--yes"], "add_remediation_actions", res)
        self.assertEqual(m.call_args.args[1][0]["parameters"], {"Force": "true"})
        gen = RemediationPlanGenerateResult(alert_id=DE, plan=parse_remediation_plan(
            {"name": "x/remediationPlans/10333", "state": "REMEDIATION_PLAN_STATE_SUGGESTED"}), started_new=True)
        text, _, m = self._run(["case", "remediation-generate", DE, "--wait", "--json"], "generate_remediation_plan", gen)
        self.assertEqual(json.loads(text)["plan"]["plan_id"], "10333")
        with self.assertRaises(SystemExit) as ctx:
            self._run(["case", "remediation-execute", "1", "2"], "execute_remediation_plan", error=ValueError("confirm"))
        self.assertEqual(ctx.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
