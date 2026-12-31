"""Workflows for Google SecOps AI-Driven Agentic Response / Remediation Plans."""

from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Union

if TYPE_CHECKING:
    from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter

from secops_engine_sdk.engine.domain import (
    RemediationAction,
    RemediationActionExecution,
    RemediationPlan,
    RemediationPlanExecution,
    RemediationPlanActionBatch,
    RemediationPlanBatch,
)
from secops_engine_sdk.engine.parsing import parse_timestamp


def _clean_id(raw_id: Union[str, int]) -> str:
    """Extracts the terminal identifier from a resource path or string."""
    return str(raw_id).strip().split("/")[-1]


def parse_remediation_action(raw: Dict[str, Any]) -> RemediationAction:
    """Parses a raw remediation action dictionary into a strongly-typed RemediationAction."""
    name = raw.get("name", "")
    action_id = _clean_id(name) if name else str(raw.get("id", ""))
    return RemediationAction(
        name=name,
        action_id=action_id,
        integration_id=raw.get("integrationId"),
        integration_instance=raw.get("integrationInstance"),
        display_name=raw.get("displayName"),
        type=raw.get("type"),
        creator=raw.get("creator"),
        action_reasoning=raw.get("actionReasoning"),
        parameters=raw.get("parameters") or {},
        target_entities=raw.get("targetEntities") or [],
        additional_data=raw.get("additionalData") or {},
        metadata=raw.get("metadata") or {},
        created_at=parse_timestamp(raw.get("createTime")),
        updated_at=parse_timestamp(raw.get("updateTime")),
        raw=raw,
    )


def _opt_int(value: Any) -> Optional[int]:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def parse_plan_execution(raw: Optional[Dict[str, Any]]) -> Optional[RemediationPlanExecution]:
    """Parses a plan's ``latestExecution`` (``None`` when the plan never ran)."""
    if not isinstance(raw, dict) or not raw:
        return None
    return RemediationPlanExecution(
        state=raw.get("state"), actions_count=_opt_int(raw.get("actionsCount")),
        pending_action_count=_opt_int(raw.get("pendingActionCount")),
        success_actions_count=_opt_int(raw.get("successActionsCount")),
        failure_actions_count=_opt_int(raw.get("failureActionsCount")), summary=raw.get("summary"),
        created_at=parse_timestamp(raw.get("createTime")), updated_at=parse_timestamp(raw.get("updateTime")), raw=raw,
    )


def parse_action_execution(raw: Dict[str, Any]) -> RemediationActionExecution:
    """Parses a ``remediationActionExecutions`` record."""
    name = raw.get("name", "")
    action_id = name.split("/remediationActions/")[1].split("/")[0] if "/remediationActions/" in name else ""
    plan_exec = raw.get("remediationPlanExecution") or ""
    result = raw.get("actionResult") or {}
    return RemediationActionExecution(
        name=name, execution_id=_clean_id(name) if name else "", action_id=action_id,
        plan_execution_id=_clean_id(plan_exec) if plan_exec else None, state=raw.get("state"),
        message=result.get("message"), result_status=_opt_int(result.get("status")),
        created_at=parse_timestamp(raw.get("createTime")), updated_at=parse_timestamp(raw.get("updateTime")), raw=raw,
    )


def parse_remediation_plan(raw: Dict[str, Any]) -> RemediationPlan:
    """Parses a raw remediation plan dictionary into a strongly-typed RemediationPlan."""
    name = raw.get("name", "")
    plan_id = _clean_id(name) if name else str(raw.get("id", ""))

    plan_data = raw.get("planData") or {}
    planning_summary = plan_data.get("planning_summary")
    usage_metadata = plan_data.get("usage_metadata") or {}
    involved_entities = plan_data.get("involved_entities") or []

    raw_actions = raw.get("actions") or []
    actions = [parse_remediation_action(a) for a in raw_actions if isinstance(a, dict)]

    case_id_val = raw.get("caseId")
    case_id_int: Optional[int] = None
    if case_id_val is not None:
        try:
            case_id_int = int(case_id_val)
        except (ValueError, TypeError):
            pass

    return RemediationPlan(
        name=name,
        plan_id=plan_id,
        alert_name=raw.get("alertName"),
        case_id=case_id_int,
        alert_id=raw.get("alertId"),
        siem_alert_id=raw.get("siemAlertId"),
        agent_session_id=raw.get("agentSessionId"),
        state=raw.get("state", "REMEDIATION_PLAN_STATE_UNSPECIFIED"),
        trigger_type=raw.get("triggerType"),
        status_details=raw.get("statusDetails"),
        agent_classified_use_case=raw.get("agentClassifiedUseCase"),
        plan_data=plan_data,
        planning_summary=planning_summary,
        usage_metadata=usage_metadata,
        involved_entities=involved_entities,
        actions=actions,
        created_at=parse_timestamp(raw.get("createTime")),
        updated_at=parse_timestamp(raw.get("updateTime")),
        raw=raw,
        latest_execution=parse_plan_execution(raw.get("latestExecution")),
    )


class ListRemediationPlansWorkflow:
    """Retrieves a batch of remediation plans filtered by case ID or custom filter."""

    def __init__(self, adapter: Optional["GoogleSecOpsAdapter"] = None):
        if adapter is None:
            from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter

            adapter = GoogleSecOpsAdapter()
        self.adapter = adapter

    def execute(
        self,
        case_id: Optional[Union[str, int]] = None,
        filter: Optional[str] = None,
        page_size: Optional[int] = None,
        page_token: Optional[str] = None,
    ) -> RemediationPlanBatch:
        res = self.adapter.list_remediation_plans(
            case_id=case_id,
            filter=filter,
            page_size=page_size,
            page_token=page_token,
        )
        raw_plans = res.get("remediationPlans") or []
        plans = [parse_remediation_plan(p) for p in raw_plans if isinstance(p, dict)]
        total_size = int(res.get("totalSize", len(plans)))
        next_page_token = res.get("nextPageToken")

        parsed_case_id: Optional[int] = None
        if case_id is not None:
            try:
                parsed_case_id = int(_clean_id(case_id))
            except (ValueError, TypeError):
                pass

        batch = RemediationPlanBatch(
            plans=plans,
            total_size=total_size,
            next_page_token=next_page_token,
            case_id=parsed_case_id,
        )
        if filter is None and case_id is None and plans:
            # Verified live 2026-12-31: unfiltered lists return the oldest plans first (IDs 1, 2, 3...),
            # stop at the page size (max 1000) with no next page, and ordering is not supported.
            batch.warnings.append(
                "Unfiltered plan lists return the oldest plans first and stop at the page size (at most 1000) "
                "with no next page, so recent plans can be missing. Filter by case_id, or by siemAlertId with "
                "filter='siemAlertId = \"de_...\"'."
            )
        return batch


class GetRemediationPlanWorkflow:
    """Retrieves an individual remediation plan by its plan ID or resource name."""

    def __init__(self, adapter: Optional["GoogleSecOpsAdapter"] = None):
        if adapter is None:
            from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter

            adapter = GoogleSecOpsAdapter()
        self.adapter = adapter

    def execute(self, plan_id: Union[str, int]) -> RemediationPlan:
        res = self.adapter.get_remediation_plan(str(plan_id))
        return parse_remediation_plan(res)


class GetAgenticResponsePlanWorkflow:
    """Composed workflow to retrieve an agentic response plan by case ID or plan ID."""

    def __init__(
        self,
        adapter: Optional["GoogleSecOpsAdapter"] = None,
        list_workflow: Optional[ListRemediationPlansWorkflow] = None,
        get_workflow: Optional[GetRemediationPlanWorkflow] = None,
    ):
        if adapter is None:
            from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter

            adapter = GoogleSecOpsAdapter()
        self.adapter = adapter
        self.list_workflow = list_workflow or ListRemediationPlansWorkflow(adapter)
        self.get_workflow = get_workflow or GetRemediationPlanWorkflow(adapter)

    def execute(
        self,
        case_id: Optional[Union[str, int]] = None,
        plan_id: Optional[Union[str, int]] = None,
    ) -> Optional[RemediationPlan]:
        if plan_id is not None:
            return self.get_workflow.execute(plan_id)
        if case_id is not None:
            batch = self.list_workflow.execute(case_id=case_id, page_size=1)
            if batch.plans:
                # Fetch full plan details if actions were not included in the list view.
                # A failed fetch propagates: returning the action-less list entry would
                # look like a plan with no actions.
                top_plan = batch.plans[0]
                if not top_plan.actions:
                    return self.get_workflow.execute(top_plan.plan_id)
                return top_plan
            return None
        raise ValueError("Either case_id or plan_id must be provided to retrieve an agentic response plan.")


def normalize_plan_id(plan_id: Union[str, int]) -> str:
    """Returns the numeric plan ID from an ID or plan resource name.

    The API only accepts positive integers; anything else makes the actions
    endpoint answer HTTP 500 (and the client retry), so reject it up front.
    """
    if isinstance(plan_id, bool):
        raise ValueError(f"plan_id must be a positive integer or plan resource name, got {plan_id!r}")
    raw = _clean_id(plan_id) if isinstance(plan_id, (str, int)) else ""
    if not raw.isdigit() or int(raw) < 1:
        raise ValueError(f"plan_id must be a positive integer or plan resource name, got {plan_id!r}")
    return str(int(raw))


class ListRemediationPlanActionsWorkflow:
    """Lists the actions of one remediation plan, with plan context and instance status.

    Live behaviour (gus-sdl, 2026-12-30): the actions endpoint never returns a
    next-page token and its ``totalSize`` equals the number returned, so any
    ``pageSize`` silently drops actions; this workflow always fetches all. It also
    returns ``{}`` for a plan that does not exist, so the plan is fetched first:
    a missing plan raises the server's 404 instead of looking like an empty plan.
    """

    def __init__(self, adapter: Any, instances_workflow: Any = None):
        self.adapter = adapter
        if instances_workflow is None:
            from secops_engine_sdk.engine.workflows.integration import ListIntegrationInstancesWorkflow

            instances_workflow = ListIntegrationInstancesWorkflow(adapter)
        self.instances_workflow = instances_workflow

    def execute(
        self,
        plan_id: Union[str, int],
        include_instance_status: bool = True,
        include_last_execution: bool = True,
    ) -> RemediationPlanActionBatch:
        pid = normalize_plan_id(plan_id)
        plan = parse_remediation_plan(self.adapter.get_remediation_plan(pid))  # 404 propagates

        res = self.adapter.list_remediation_actions(plan_id=pid)
        raw_actions = res.get("remediationActions") or []
        if not isinstance(raw_actions, list):
            raise ValueError(f"Unexpected 'remediationActions' type in response: {type(raw_actions).__name__}")
        actions = [parse_remediation_action(a) for a in raw_actions if isinstance(a, dict)]

        instances_seen: Optional[int] = None
        if include_instance_status:
            # One call for every instance; errors propagate (no silent "unknown" status).
            by_id = {inst.identifier: inst for inst in self.instances_workflow.execute()}
            instances_seen = len(by_id)
            for action in actions:
                ref = _clean_id(action.integration_instance) if action.integration_instance else ""
                if not ref:
                    continue  # no instance referenced: status stays unknown (None)
                inst = by_id.get(ref)
                action.instance_found = inst is not None
                action.instance_configured = bool(inst.is_configured) if inst else False
                action.instance_environment = inst.environment if inst else None
                action.instance_display_name = inst.display_name if inst else None
                action.runnable = bool(inst and inst.is_configured)

        executions_seen: Optional[int] = None
        if include_last_execution and actions:
            # Latest execution per action; errors propagate (no silent "never ran").
            res_ex = self.adapter.list_remediation_action_executions(pid, page_size=1000)
            records = [parse_action_execution(r) for r in res_ex.get("remediationActionExecutions") or []]
            executions_seen = len(records)
            latest: Dict[str, RemediationActionExecution] = {}
            for rec in records:
                prev = latest.get(rec.action_id)
                if prev is None or int(rec.plan_execution_id or 0) >= int(prev.plan_execution_id or 0):
                    latest[rec.action_id] = rec
            for action in actions:
                rec = latest.get(action.action_id)
                if rec is not None:
                    action.last_execution_state = rec.state
                    action.last_execution_message = rec.message

        return RemediationPlanActionBatch(
            actions=actions,
            plan_id=pid,
            plan_name=plan.name,
            plan_state=plan.state,
            status_details=plan.status_details,
            case_id=plan.case_id,
            alert_id=plan.alert_id,
            siem_alert_id=plan.siem_alert_id,
            alert_name=plan.alert_name,
            instance_status_included=include_instance_status,
            provenance={
                "endpoints": ["remediationPlans/{plan_id}", "remediationPlans/{plan_id}/remediationActions"]
                + (["integrations/-/integrationInstances"] if include_instance_status else [])
                + (["remediationPlans/{plan_id}/remediationActions/-/remediationActionExecutions"]
                   if include_last_execution else []),
                "actions_listed": len(actions),
                "plan_embedded_action_count": len(plan.actions),
                "integration_instances_seen": instances_seen,
                "executions_seen": executions_seen,
            },
        )


class ListRemediationActionsWorkflow:
    """Lists actions for a specific remediation plan (one raw page).

    Superseded by ListRemediationPlanActionsWorkflow: the server ignores page
    tokens and ``page_size`` drops actions without notice.
    """

    def __init__(self, adapter: Optional["GoogleSecOpsAdapter"] = None):
        if adapter is None:
            from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter

            adapter = GoogleSecOpsAdapter()
        self.adapter = adapter

    def execute(
        self,
        plan_id: Union[str, int],
        page_size: Optional[int] = None,
        page_token: Optional[str] = None,
    ) -> List[RemediationAction]:
        res = self.adapter.list_remediation_actions(
            plan_id=str(plan_id),
            page_size=page_size,
            page_token=page_token,
        )
        raw_actions = res.get("remediationActions") or []
        return [parse_remediation_action(a) for a in raw_actions if isinstance(a, dict)]


class GetRemediationActionWorkflow:
    """Retrieves a specific remediation action by action ID."""

    def __init__(self, adapter: Optional["GoogleSecOpsAdapter"] = None):
        if adapter is None:
            from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter

            adapter = GoogleSecOpsAdapter()
        self.adapter = adapter

    def execute(
        self,
        plan_id: Union[str, int],
        action_id: Union[str, int],
    ) -> RemediationAction:
        res = self.adapter.get_remediation_action(
            plan_id=str(plan_id),
            action_id=str(action_id),
        )
        return parse_remediation_action(res)
