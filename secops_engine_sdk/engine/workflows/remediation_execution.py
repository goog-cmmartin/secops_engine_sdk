"""Remediation Agent (REMa) writes: generate a plan, run plan actions, add analyst actions,
and read action execution records.

Behaviour verified live 2026-12-31 on a demo tenant:
- ``remediationPlans:generate`` returns the alert's existing active plan unchanged, or a new
  INITIALIZED plan that becomes SUGGESTED (or ERROR) in the background (about 5 minutes).
- ``remediationPlans/{id}:execute`` takes ``{"actions": [{"action": RemediationAction}]}``.
  An action with its ``name`` runs that plan action only. An action without a ``name`` is
  added to the plan as an analyst action (``ACTION_INSTANCE_CREATOR_USER``) and run in the
  same call; the platform refuses actions that are not remediation actions. Added actions
  cannot be deleted. A request without ``actions`` runs EVERY action in the plan.
- Execution is synchronous; a failed integration call is reported per action
  (for example "Integration ... is not configured for the environment").
"""

import time
from typing import Any, Callable, Dict, List, Optional, Set, Union

from secops_engine_sdk.engine.domain import (
    RemediationActionExecution,
    RemediationExecuteResult,
    RemediationPlan,
    RemediationPlanGenerateResult,
)
from secops_engine_sdk.engine.workflows.remediation_plan import (
    normalize_plan_id,
    parse_action_execution,
    parse_remediation_plan,
)
from secops_engine_sdk.engine.workflows.tina_investigation import PENDING_STATUSES, resolve_siem_alert_id

GENERATING_STATES = ("REMEDIATION_PLAN_STATE_INITIALIZED", "REMEDIATION_PLAN_STATE_REQUESTED")
SUGGESTED = "REMEDIATION_PLAN_STATE_SUGGESTED"


def _plan_ids_for_alert(adapter: Any, siem_alert_id: str) -> Set[str]:
    res = adapter.list_remediation_plans(filter=f'siemAlertId = "{siem_alert_id}"')
    return {str(p.get("name", "")).rsplit("/", 1)[-1] for p in res.get("remediationPlans") or []}


class GenerateRemediationPlanWorkflow:
    """Asks REMa for a plan for one SIEM alert, optionally waiting until it is ready."""

    def __init__(self, adapter: Any, sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic):
        self.adapter = adapter
        self._sleep = sleep
        self._clock = clock

    def execute(self, alert: Any, wait: bool = False, timeout_s: float = 900.0,
                poll_s: float = 15.0) -> RemediationPlanGenerateResult:
        alert_id = resolve_siem_alert_id(alert)
        latest = self.adapter.get_alert_latest_investigation(alert_id)
        if isinstance(latest, dict) and latest.get("status") in PENDING_STATUSES:
            raise ValueError(f"The Triage Agent investigation for {alert_id} is still {latest.get('status')}; "
                             "the platform rejects plan generation until it finishes.")
        before = _plan_ids_for_alert(self.adapter, alert_id)
        plan = parse_remediation_plan(self.adapter.generate_remediation_plan(alert_id))
        if not plan.plan_id:
            raise RuntimeError("remediationPlans:generate returned no plan name.")
        result = RemediationPlanGenerateResult(alert_id=alert_id, plan=plan, started_new=plan.plan_id not in before)
        if not result.started_new:
            result.warnings.append(f"Returned the existing active plan {plan.plan_id} ({plan.state}); no new plan started.")
        if not wait or plan.state not in GENERATING_STATES:
            return result
        result.waited = True
        deadline = self._clock() + max(0.0, timeout_s)
        while True:
            self._sleep(poll_s)
            try:
                current = parse_remediation_plan(self.adapter.get_remediation_plan(plan.plan_id))
            except Exception as ex:
                raise RuntimeError(f"Plan {plan.plan_id} was requested for {alert_id}, but polling failed: {ex}") from ex
            result.plan = current
            if current.state not in GENERATING_STATES:
                if current.state != SUGGESTED:
                    result.warnings.append(f"Plan {plan.plan_id} ended {current.state}: {current.status_details or ''}".strip())
                return result
            if self._clock() >= deadline:
                result.timed_out = True
                result.warnings.append(f"Plan {plan.plan_id} still {current.state} after {timeout_s}s.")
                return result


class ListRemediationActionExecutionsWorkflow:
    """Execution records for one action or all actions of a plan."""

    def __init__(self, adapter: Any):
        self.adapter = adapter

    def execute(self, plan_id: Union[str, int], action_id: Optional[Union[str, int]] = None,
                include_all_executions: bool = False) -> List[RemediationActionExecution]:
        pid = normalize_plan_id(plan_id)
        aid = normalize_plan_id(action_id) if action_id is not None else None
        res = self.adapter.list_remediation_action_executions(pid, action_id=aid,
                                                              include_all_executions=include_all_executions,
                                                              page_size=1000)
        records = [parse_action_execution(r) for r in res.get("remediationActionExecutions") or []]
        return sorted(records, key=lambda r: (int(r.plan_execution_id or 0), r.action_id))


class _PlanRunner:
    def __init__(self, adapter: Any):
        self.adapter = adapter
        self.executions = ListRemediationActionExecutionsWorkflow(adapter)

    def load(self, plan_id: Union[str, int], allow_rerun: bool) -> RemediationPlan:
        pid = normalize_plan_id(plan_id)
        plan = parse_remediation_plan(self.adapter.get_remediation_plan(pid))
        if plan.state != SUGGESTED:
            raise ValueError(f"Plan {pid} is {plan.state}; only {SUGGESTED} plans can run actions.")
        if plan.latest_execution and not allow_rerun:
            raise ValueError(f"Plan {pid} already ran ({plan.latest_execution.state}: "
                             f"{(plan.latest_execution.summary or '')[:200]}). Pass allow_rerun=True to run again; "
                             "running again repeats the actions.")
        return plan

    def run(self, plan: RemediationPlan, actions: List[Dict[str, Any]], result: RemediationExecuteResult) -> None:
        self.adapter.execute_remediation_plan(plan.plan_id, actions)
        after = parse_remediation_plan(self.adapter.get_remediation_plan(plan.plan_id))
        result.execution = after.latest_execution
        records = self.executions.execute(plan.plan_id, include_all_executions=True)
        run_ids = [int(r.plan_execution_id) for r in records if r.plan_execution_id and r.action_id in result.action_ids]
        latest_run = str(max(run_ids)) if run_ids else None
        result.action_executions = [r for r in records if r.plan_execution_id == latest_run
                                    and r.action_id in result.action_ids]
        for r in result.action_executions:
            if not (r.state or "").endswith("SUCCESS"):
                result.warnings.append(f"Action {r.action_id} ended {r.state}: {r.message}")
        if len(result.action_executions) != len(result.action_ids):
            result.warnings.append(f"Ran {len(result.action_ids)} actions but found {len(result.action_executions)} "
                                   "execution records for the latest run.")


class ExecuteRemediationPlanWorkflow:
    """Runs selected actions of a SUGGESTED plan; always sends an explicit action list."""

    def __init__(self, adapter: Any):
        self.runner = _PlanRunner(adapter)

    def execute(self, plan_id: Union[str, int], action_ids: List[Union[str, int]], confirm: bool = False,
                allow_rerun: bool = False) -> RemediationExecuteResult:
        if not action_ids:
            raise ValueError("action_ids must list at least one action; the SDK never runs a whole plan implicitly.")
        ids = [normalize_plan_id(a) for a in action_ids]
        if len(set(ids)) != len(ids):
            raise ValueError(f"Duplicate action IDs {ids}; each listed action would run once per listing.")
        if not confirm:
            raise ValueError("Remediation actions change external systems and cannot be undone; pass confirm=True.")
        plan = self.runner.load(plan_id, allow_rerun)
        by_id = {a.action_id: a for a in plan.actions}
        unknown = [a for a in ids if a not in by_id]
        if unknown:
            raise ValueError(f"Actions {unknown} are not in plan {plan.plan_id}; its actions: {sorted(by_id)}.")
        result = RemediationExecuteResult(plan_id=plan.plan_id, action_ids=ids)
        self.runner.run(plan, [{"name": by_id[a].name} for a in ids], result)
        return result


class AddRemediationActionsWorkflow:
    """Adds analyst actions to a SUGGESTED plan and runs them (the platform has no add-without-run)."""

    def __init__(self, adapter: Any, instances_workflow: Any = None):
        self.adapter = adapter
        self.runner = _PlanRunner(adapter)
        if instances_workflow is None:
            from secops_engine_sdk.engine.workflows.integration import ListIntegrationInstancesWorkflow

            instances_workflow = ListIntegrationInstancesWorkflow(adapter)
        self.instances_workflow = instances_workflow

    def _instance(self, integration: str, wanted: Optional[str], instances: List[Any], idx: int) -> str:
        mine = [i for i in instances if str(i.integration_identifier).lower() == integration.lower()]
        if wanted:
            match = [i for i in mine if i.identifier == wanted.rsplit("/", 1)[-1]]
            if not match:
                raise ValueError(f"actions[{idx}]: instance {wanted!r} is not an instance of {integration}; "
                                 f"its instances: {[i.identifier for i in mine] or 'none'}.")
            if not match[0].is_configured:
                raise ValueError(f"actions[{idx}]: instance {wanted!r} of {integration} is not configured.")
            return match[0].identifier
        configured = [i for i in mine if i.is_configured]
        if len(configured) == 1:
            return configured[0].identifier
        if not configured:
            raise ValueError(f"actions[{idx}]: {integration} has no configured instance, so the action could not run.")
        raise ValueError(f"actions[{idx}]: {integration} has {len(configured)} configured instances "
                         f"({[i.identifier for i in configured]}); pass 'instance'.")

    def execute(self, plan_id: Union[str, int], actions: List[Dict[str, Any]], confirm: bool = False,
                allow_rerun: bool = True) -> RemediationExecuteResult:
        if not actions:
            raise ValueError("actions must list at least one action.")
        if not confirm:
            raise ValueError("Added actions run immediately, change external systems and cannot be removed from "
                             "the plan; pass confirm=True.")
        plan = self.runner.load(plan_id, allow_rerun)
        instances = list(self.instances_workflow.execute())
        payload: List[Dict[str, Any]] = []
        for i, spec in enumerate(actions):
            integration = str(spec.get("integration") or "").strip()
            name = str(spec.get("action") or "").strip()
            if not integration or not name:
                raise ValueError(f"actions[{i}] needs 'integration' and 'action'.")
            entities = [str(t).strip() for t in spec.get("entities") or [] if str(t).strip()]
            body: Dict[str, Any] = {
                "integrationId": integration, "displayName": name,
                "integrationInstance": self._instance(integration, spec.get("instance"), instances, i),
                "targetEntities": [{"identifier": t} for t in entities],
                "actionReasoning": str(spec.get("reasoning") or "Added by an analyst via the SecOps SDK"),
            }
            params = spec.get("parameters") or {}
            if params:
                body["parameters"] = {str(k): str(v).lower() if isinstance(v, bool) else str(v) for k, v in params.items()}
            payload.append(body)
        before = {a.action_id for a in plan.actions}
        result = RemediationExecuteResult(plan_id=plan.plan_id)
        self.adapter.execute_remediation_plan(plan.plan_id, payload)
        after = parse_remediation_plan(self.adapter.get_remediation_plan(plan.plan_id))
        result.added_actions = [a for a in after.actions if a.action_id not in before]
        result.action_ids = [a.action_id for a in result.added_actions]
        result.execution = after.latest_execution
        records = self.runner.executions.execute(plan.plan_id, include_all_executions=True)
        result.action_executions = [r for r in records if r.action_id in result.action_ids]
        for r in result.action_executions:
            if not (r.state or "").endswith("SUCCESS"):
                result.warnings.append(f"Added action {r.action_id} ended {r.state}: {r.message}")
        if len(result.added_actions) != len(payload):
            result.warnings.append(f"Sent {len(payload)} actions but {len(result.added_actions)} were added to the plan.")
        return result


__all__ = [
    "AddRemediationActionsWorkflow",
    "ExecuteRemediationPlanWorkflow",
    "GenerateRemediationPlanWorkflow",
    "ListRemediationActionExecutionsWorkflow",
]
