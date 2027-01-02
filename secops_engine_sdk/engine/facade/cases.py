"""Engine mixin: Cases, alerts, remediation plans, Triage agent investigations."""

import warnings
from typing import Any, Dict, List, Optional, Union


from secops_engine_sdk.engine.domain import (
    AlertInvestigation,
    CaseCommentRecord,
    CaseInvestigation,
    CaseListBatch,
    CaseSearchBatch,
    CaseSearchPrefix,
    CaseSearchQuery,
    CaseStatus,
    CasePriority,
    CaseTimeline,
    CaseTriageAssessment,
    CaseTriageBatch,
    CaseAiInvestigationResult,
    CaseWallResult,
    CaseEvidenceBatchResult,
    CaseDetectionCorrelationResult,
    CaseUpdateResult,
    CaseAlertUpdateResult,
    CaseClosureResult,
    EnrichmentCatalog,
    RemediationActionExecution,
    RemediationExecuteResult,
    RemediationPlanGenerateResult,
    EnrichmentRunResult,
    CaseAlertRecommendationJob,
    CaseAlertRecommendation,
    CaseSummary,
    RemediationAction,
    RemediationPlan,
    RemediationPlanActionBatch,
    RemediationPlanBatch,
    TinaInvestigation,
    TinaInvestigationBatch,
    TinaTriggerResult,
)
from secops_engine_sdk.engine.domain.manual_case import ManualCaseResult
from secops_engine_sdk.engine.workflows.case_create import CreateManualCaseWorkflow
from secops_engine_sdk.engine.workflows.alert_enrichment import (
    ListEnrichmentActionsWorkflow,
    RunEnrichmentActionsWorkflow,
)
from secops_engine_sdk.engine.workflows.alert_investigation import InvestigateAlertWorkflow
from secops_engine_sdk.engine.workflows.case_actions import (
    AssignCaseWorkflow,
    CreateCaseAlertRecommendationWorkflow,
    FetchCaseAlertRecommendationWorkflow,
    GetCaseAlertRecommendationWorkflow,
    GetCaseSummaryWorkflow,
    GetOrCreateCaseSummaryWorkflow,
    SetCaseAlertPriorityWorkflow,
    SetCaseIncidentWorkflow,
    SetCaseStageWorkflow,
    UpdateCaseAlertWorkflow,
    UpdateCaseWorkflow,
)
from secops_engine_sdk.engine.workflows.remediation_execution import (
    AddRemediationActionsWorkflow,
    ExecuteRemediationPlanWorkflow,
    GenerateRemediationPlanWorkflow,
    ListRemediationActionExecutionsWorkflow,
)
from secops_engine_sdk.engine.workflows.remediation_plan import (
    GetAgenticResponsePlanWorkflow,
    GetRemediationActionWorkflow,
    GetRemediationPlanWorkflow,
    ListRemediationPlanActionsWorkflow,
    ListRemediationPlansWorkflow,
)
from secops_engine_sdk.engine.workflows.tina_investigation import (
    GetAlertLatestTinaInvestigationWorkflow,
    GetTinaInvestigationWorkflow,
    ListTinaInvestigationsWorkflow,
    TriggerTinaInvestigationWorkflow,
)
from secops_engine_sdk.engine.workflows.case_investigation import (
    AddCaseCommentWorkflow,
    InvestigateCaseWorkflow,
)
from secops_engine_sdk.engine.workflows.case_closure import CaseClosureWorkflow
from secops_engine_sdk.engine.workflows.case_list import ListCasesWorkflow
from secops_engine_sdk.engine.workflows.case_search import SearchCasesWorkflow
from secops_engine_sdk.engine.domain.identity import IdentityResolution
from secops_engine_sdk.engine.domain.incident import IncidentScope
from secops_engine_sdk.engine.workflows.incident_scope import IncidentScopeWorkflow
from secops_engine_sdk.engine.workflows.entity_identity import ResolveIdentitiesWorkflow
from secops_engine_sdk.engine.workflows.case_triage import (
    CaseTriageWorkflow,
    GetCaseTimelineWorkflow,
    OrchestrateCaseTriageWorkflow,
)
from secops_engine_sdk.engine.workflows.case_ai_investigation import InvestigateCaseWithAIWorkflow
from secops_engine_sdk.engine.workflows.case_wall import (
    GetCaseWallWorkflow,
    ListCaseCommentsWorkflow,
)
from secops_engine_sdk.engine.workflows.case_evidence import (
    AttachCaseEvidenceWorkflow,
    DetachCaseEvidenceWorkflow,
)
from secops_engine_sdk.engine.workflows.correlate_silent_detections import CorrelateSilentDetectionsWorkflow
from secops_engine_sdk.engine.workflows.related_cases_by_entity import (
    RelatedCasesByEntityResult,
    RelatedCasesByEntityWorkflow,
)
from secops_engine_sdk.engine.facade._base import capability
from secops_engine_sdk.engine.facade._helpers import _filter_priorities, _normalize_case_id, _resolve_case_alert_name


class CasesMixin:
    """Cases, alerts, remediation plans, Triage agent investigations."""

    _WORKFLOWS = {
        "_create_manual_case_wf": lambda e: CreateManualCaseWorkflow(
            e.adapter, caller_soar_user=lambda: e.get_caller_identity().soar_user_id,
            attach=lambda cid, ids: e.attach_case_evidence(cid, ids, default_evidence_type="EVIDENCE_TYPE_DETECTION")),
        "_investigate_case_wf": lambda e: InvestigateCaseWorkflow(e.adapter),
        "_add_case_comment_wf": lambda e: AddCaseCommentWorkflow(e.adapter),
        "_list_case_comments_wf": lambda e: ListCaseCommentsWorkflow(e.adapter),
        "_get_case_wall_wf": lambda e: GetCaseWallWorkflow(e.adapter),
        "_attach_case_evidence_wf": lambda e: AttachCaseEvidenceWorkflow(e.adapter),
        "_detach_case_evidence_wf": lambda e: DetachCaseEvidenceWorkflow(e.adapter),
        "_correlate_silent_detections_wf": lambda e: CorrelateSilentDetectionsWorkflow(e.adapter),
        "_related_cases_by_entity_wf": lambda e: RelatedCasesByEntityWorkflow(e.adapter),
        "_update_case_wf": lambda e: UpdateCaseWorkflow(e.adapter),
        "_case_closure_wf": lambda e: CaseClosureWorkflow(e.adapter),
        "_assign_case_wf": lambda e: AssignCaseWorkflow(e.adapter),
        "_set_case_stage_wf": lambda e: SetCaseStageWorkflow(e.adapter),
        "_set_case_incident_wf": lambda e: SetCaseIncidentWorkflow(e.adapter),
        "_update_case_alert_wf": lambda e: UpdateCaseAlertWorkflow(e.adapter),
        "_set_case_alert_priority_wf": lambda e: SetCaseAlertPriorityWorkflow(e.adapter),
        "_create_case_alert_recommendation_wf": lambda e: CreateCaseAlertRecommendationWorkflow(e.adapter),
        "_fetch_case_alert_recommendation_wf": lambda e: FetchCaseAlertRecommendationWorkflow(e.adapter),
        "_get_case_alert_recommendation_wf": lambda e: GetCaseAlertRecommendationWorkflow(e.adapter),
        "_get_or_create_case_summary_wf": lambda e: GetOrCreateCaseSummaryWorkflow(e.adapter),
        "_get_case_summary_wf": lambda e: GetCaseSummaryWorkflow(e.adapter),
        "_list_remediation_plans_wf": lambda e: ListRemediationPlansWorkflow(e.adapter),
        "_get_remediation_plan_wf": lambda e: GetRemediationPlanWorkflow(e.adapter),
        "_get_agentic_response_plan_wf": lambda e: GetAgenticResponsePlanWorkflow(
            e.adapter,
            list_workflow=e._list_remediation_plans_wf,
            get_workflow=e._get_remediation_plan_wf,
        ),
        "_list_remediation_plan_actions_wf": lambda e: ListRemediationPlanActionsWorkflow(e.adapter),
        "_get_remediation_action_wf": lambda e: GetRemediationActionWorkflow(e.adapter),
        "_list_tina_investigations_wf": lambda e: ListTinaInvestigationsWorkflow(e.adapter),
        "_get_tina_investigation_wf": lambda e: GetTinaInvestigationWorkflow(e.adapter),
        "_get_alert_latest_tina_investigation_wf": lambda e: GetAlertLatestTinaInvestigationWorkflow(e.adapter),
        "_trigger_tina_investigation_wf": lambda e: TriggerTinaInvestigationWorkflow(e.adapter),
        "_list_enrichment_actions_wf": lambda e: ListEnrichmentActionsWorkflow(e.adapter),
        "_run_enrichment_actions_wf": lambda e: RunEnrichmentActionsWorkflow(e.adapter),
        "_generate_remediation_plan_wf": lambda e: GenerateRemediationPlanWorkflow(e.adapter),
        "_execute_remediation_plan_wf": lambda e: ExecuteRemediationPlanWorkflow(e.adapter),
        "_add_remediation_actions_wf": lambda e: AddRemediationActionsWorkflow(e.adapter),
        "_list_remediation_action_executions_wf": lambda e: ListRemediationActionExecutionsWorkflow(e.adapter),
        "_investigate_alert_wf": lambda e: InvestigateAlertWorkflow(e.adapter),
        "_search_cases_wf": lambda e: SearchCasesWorkflow(e.adapter),
        "_list_cases_wf": lambda e: ListCasesWorkflow(e.adapter),
        "_case_triage_wf": lambda e: CaseTriageWorkflow(e.adapter),
        "_get_case_timeline_wf": lambda e: GetCaseTimelineWorkflow(e.adapter),
        "_resolve_identities_wf": lambda e: ResolveIdentitiesWorkflow(e.investigate_case, e._summarize_entity_wf, e._search_udm_wf),
        "_incident_scope_wf": lambda e: IncidentScopeWorkflow(e.resolve_case_identities, e.aggregate_udm, e._search_cases_wf, e.investigate_case),
        "_orchestrate_case_triage_wf": lambda e: OrchestrateCaseTriageWorkflow(e.adapter, triage_workflow=e._case_triage_wf),
        "_case_ai_investigate_wf": lambda e: InvestigateCaseWithAIWorkflow(
            e.adapter,
            investigate_workflow=e._investigate_case_wf,
            case_summary_workflow=e._get_case_summary_wf,
            search_udm_workflow=e._search_udm_wf,
            incident_workflow=e._set_case_incident_wf,
            update_alert_workflow=e._update_case_alert_wf,
            add_comment_workflow=e._add_case_comment_wf,
        ),
    }

    @capability(
        capability_id="case.investigate",
        name="SOAR Case Workspace Deep Investigation",
        description="Aggregates case metadata, security alerts, involved entities, and analyst comments.",
        category="case",
        mcp_tool_name="investigate_case",
        composed=True,
        agent={"tenant_read_only": True},
        evidence_path="evidence/case/investigate",
    )
    def investigate_case(self, case_id: Union[str, int]) -> CaseInvestigation:
        """Executes the Case Investigation Workspace workflow."""
        return self._investigate_case_wf.execute(case_id=_normalize_case_id(case_id))

    @capability(
        capability_id="case.comment",
        name="Add Case Comment Record",
        description="Adds structured analyst investigation comments to a SOAR case.",
        category="case",
        mcp_tool_name="add_case_comment",
        composed=False,
        side_effects=["write_case_comment"],
        evidence_path="evidence/case/comment",
    )
    def add_case_comment(self, case_id: Union[str, int], comment: str) -> CaseCommentRecord:
        """Executes the Add Case Comment workflow."""
        return self._add_case_comment_wf.execute(case_id=_normalize_case_id(case_id), comment=comment)

    @capability(
        capability_id="case.list_comments",
        name="List SOAR Case Comments",
        description="Lists all analyst comments and AI assessment notes for a SOAR case.",
        category="case",
        mcp_tool_name="list_case_comments",
        composed=False,
        evidence_path="evidence/case/comments",
    )
    def list_case_comments(self, case_id: Union[str, int]) -> List[CaseCommentRecord]:
        """Lists all analyst comments and AI assessment notes for a SOAR case (`case.list_comments`)."""
        return self._list_case_comments_wf.execute(case_id=_normalize_case_id(case_id))

    @capability(
        capability_id="case.get_wall",
        name="Get SOAR Case Activity Wall",
        description="Retrieves the complete SOAR case activity stream including status changes, tag updates, and playbook execution steps.",
        category="case",
        mcp_tool_name="get_case_wall",
        composed=False,
        evidence_path="evidence/case/wall",
    )
    def get_case_wall(
        self,
        case_id: Union[str, int],
        limit: int = 50,
        page_token: Optional[str] = None,
        activity_type: Optional[str] = None,
    ) -> CaseWallResult:
        """Retrieves and parses the complete SOAR Case Activity Wall (`case.get_wall`)."""
        return self._get_case_wall_wf.execute(
            case_id=_normalize_case_id(case_id),
            limit=limit,
            page_token=page_token,
            activity_type=activity_type,
        )

    @capability(
        capability_id="case.evidence.attach",
        name="Attach Evidence to Case",
        description="Batch attaches evidence items (detections, events, alerts) to a Google SecOps case.",
        category="case",
        mcp_tool_name="attach_case_evidence",
        composed=False,
        side_effects=["write_case_evidence"],
        evidence_path="evidence/case/evidence/attach",
    )
    def attach_case_evidence(
        self,
        case_id: Union[str, int],
        evidence_items: List[Union[Dict[str, Any], str]],
        default_evidence_type: str = "EVIDENCE_TYPE_DETECTION",
    ) -> CaseEvidenceBatchResult:
        """Batch attaches evidence items (detections, events, alerts) to a SOAR Case."""
        return self._attach_case_evidence_wf.execute(
            case_id=_normalize_case_id(case_id),
            evidence_items=evidence_items,
            default_evidence_type=default_evidence_type,
        )

    @capability(
        capability_id="case.evidence.detach",
        name="Detach Evidence from Case",
        description="Batch detaches evidence items from a Google SecOps case.",
        category="case",
        mcp_tool_name="detach_case_evidence",
        composed=False,
        side_effects=["delete_case_evidence"],
        evidence_path="evidence/case/evidence/detach",
    )
    def detach_case_evidence(
        self,
        case_id: Union[str, int],
        evidence_items: List[Union[Dict[str, Any], str]],
        default_evidence_type: str = "EVIDENCE_TYPE_DETECTION",
    ) -> CaseEvidenceBatchResult:
        """Batch detaches evidence items from a SOAR Case."""
        return self._detach_case_evidence_wf.execute(
            case_id=_normalize_case_id(case_id),
            evidence_items=evidence_items,
            default_evidence_type=default_evidence_type,
        )

    def attach_detections_to_case(
        self, case_id: Union[str, int], detection_ids: List[str]
    ) -> CaseEvidenceBatchResult:
        """Convenience method to attach non-alerting SIEM detections to a SOAR Case."""
        return self.attach_case_evidence(
            case_id=case_id,
            evidence_items=detection_ids,
            default_evidence_type="EVIDENCE_TYPE_DETECTION",
        )

    def attach_events_to_case(
        self, case_id: Union[str, int], event_ids: List[str]
    ) -> CaseEvidenceBatchResult:
        """Convenience method to attach individual UDM log events to a SOAR Case."""
        return self.attach_case_evidence(
            case_id=case_id,
            evidence_items=event_ids,
            default_evidence_type="EVIDENCE_TYPE_EVENT",
        )

    @capability(
        capability_id="case.detection.correlate",
        name="Correlate Silent Detections to Case",
        description="Pivots across all entities involved in a case, searches UDM for non-alerting detections or matching events, and attaches them as case evidence.",
        category="case",
        mcp_tool_name="correlate_silent_detections",
        composed=True,
        uses=("case.investigate", "search.udm", "case.evidence.attach", "case.comment"),
        side_effects=["attaches_case_evidence", "writes_case_comment"],
        evidence_path="evidence/case/detection/correlate",
    )
    def correlate_silent_detections(
        self,
        case_id: Union[str, int],
        lookback_hours: int = 24,
        attach_to_case: bool = False,
        attach_entities: bool = True,
        post_wall_comment: bool = False,
        entity_filter: Optional[List[str]] = None,
        max_events: int = 1000,
    ) -> CaseDetectionCorrelationResult:
        """Correlates a SOAR case's involved entities with silent (non-alerting) detections in UDM."""
        return self._correlate_silent_detections_wf.execute(
            case_id=_normalize_case_id(case_id),
            lookback_hours=lookback_hours,
            attach_to_case=attach_to_case,
            attach_entities=attach_entities,
            post_wall_comment=post_wall_comment,
            entity_filter=entity_filter,
            max_events=max_events,
        )

    @capability(
        capability_id="case.related_by_entity",
        name="Find Related Cases by Entity",
        description="Correlates a SOAR case's involved entities across active and historical SOAR cases.",
        category="case",
        mcp_tool_name="find_related_cases_by_entity",
        composed=True,
        uses=("case.investigate", "case.search", "case.comment"),
        side_effects=["writes_case_comment"],
        evidence_path="docs/WORKFLOW_EXECUTION_GUIDE.md",
    )
    def find_related_cases_by_entity(
        self,
        case_id: Union[str, int],
        lookback_days: int = 90,
        case_status_scope: str = "ALL",
        min_shared_entities: int = 1,
        max_related_cases: int = 50,
        max_entities_to_search: int = 25,
        include_threat_actors: bool = False,
        entity_filter: Optional[List[str]] = None,
        entity_filter_mode: str = "AUTO",
        post_wall_comment: bool = False,
        secops_ui_base_url: str = "",
    ) -> RelatedCasesByEntityResult:
        """Correlates a SOAR case's involved entities across active and historical SOAR cases."""
        return self._related_cases_by_entity_wf.execute(
            case_id=_normalize_case_id(case_id),
            lookback_days=lookback_days,
            case_status_scope=case_status_scope,
            min_shared_entities=min_shared_entities,
            max_related_cases=max_related_cases,
            max_entities_to_search=max_entities_to_search,
            include_threat_actors=include_threat_actors,
            entity_filter=entity_filter,
            entity_filter_mode=entity_filter_mode,
            post_wall_comment=post_wall_comment,
            secops_ui_base_url=secops_ui_base_url,
        )

    def add_case_alert_entity(
        self,
        case_id: Union[str, int],
        case_alert_id: Union[str, int],
        identifier: str,
        entity_type: str = "IP",
    ) -> Dict[str, Any]:
        """Manually attaches an involved entity to a specific case alert."""
        return self.adapter.add_case_alert_entity(
            case_id=str(case_id),
            case_alert_id=str(case_alert_id),
            identifier=identifier,
            entity_type=entity_type,
        )

    @capability(
        capability_id="case.update",
        name="Update SOAR Case Properties",
        description="Mutates case attributes such as assignee, stage, incident flag, or priority.",
        category="case",
        mcp_tool_name="update_case",
        composed=False,
        side_effects=["write_case"],
        evidence_path="evidence/case/update",
    )
    def update_case(
        self,
        case_id: Union[str, int],
        assignee: Optional[str] = None,
        stage: Optional[str] = None,
        incident: Optional[bool] = None,
        priority: Optional[str] = None,
        updates: Optional[Dict[str, Any]] = None,
        update_mask: Optional[str] = None,
    ) -> CaseUpdateResult:
        """Executes the Update Case workflow."""
        return self._update_case_wf.execute(
            case_id=_normalize_case_id(case_id),
            assignee=assignee,
            stage=stage,
            incident=incident,
            priority=priority,
            updates=updates,
            update_mask=update_mask,
        )

    @capability(
        capability_id="case.close",
        name="Close SOAR Cases",
        description=(
            "Closes one or more cases with a close reason, a root cause configured for that reason, and a comment; closes their open alerts. Skips cases already closed and reads back each case's status."
        ),
        category="case",
        mcp_tool_name="execute_bulk_close_case",
        composed=False,
        side_effects=["close_case"],
        evidence_path="evidence/case/close",
    )
    def close_cases(
        self,
        case_ids: Union[str, int, List[Union[str, int]]],
        reason: str,
        root_cause: str,
        comment: str,
        confirm: bool = False,
    ) -> CaseClosureResult:
        """Closes cases (``cases:executeBulkClose``).

        ``reason`` is one of MALICIOUS, NOT_MALICIOUS, MAINTENANCE, INCONCLUSIVE or
        UNKNOWN. ``root_cause`` must be configured for that reason in the tenant's case
        close definitions (``list_case_close_definitions``); matching ignores case.
        ``comment`` is required. More than 10 cases need ``confirm=True``.

        Closing a case closes all of its open alerts; alerts closed earlier keep their
        own closure details. This is the only way to close a case's last open alert.
        Bulk close does not set custom closure fields. Side effects observed live: the
        case is reassigned to the caller, its playbook workflow is terminated, and the
        verdict is written back to linked SIEM alerts. Use ``reopen_cases`` to undo the
        status; the assignee and playbook state are not restored.
        """
        return self._case_closure_wf.close(case_ids=case_ids, reason=reason, root_cause=root_cause,
                                           comment=comment, confirm=confirm)

    def close_case(self, case_id: Union[str, int], reason: str, root_cause: str, comment: str) -> CaseClosureResult:
        """Closes one case; see ``close_cases``."""
        return self.close_cases([case_id], reason=reason, root_cause=root_cause, comment=comment)

    @capability(
        capability_id="case.reopen",
        name="Reopen SOAR Cases",
        description="Reopens closed cases with a comment; skips cases that are not closed and reads back each case's status.",
        category="case",
        mcp_tool_name="reopen_cases",
        composed=False,
        side_effects=["reopen_case"],
        evidence_path="evidence/case/reopen",
    )
    def reopen_cases(
        self,
        case_ids: Union[str, int, List[Union[str, int]]],
        comment: str,
        confirm: bool = False,
    ) -> CaseClosureResult:
        """Reopens closed cases (``cases:executeBulkReopen``); their alerts return to OPEN.

        ``comment`` is required; more than 10 cases need ``confirm=True``. The assignee
        set at close time is kept, and playbooks do not resume.
        """
        return self._case_closure_wf.reopen(case_ids=case_ids, comment=comment, confirm=confirm)

    @capability(
        capability_id="case.assign",
        name="Assign SOAR Case",
        description="Assigns a SOAR case to a SOC role (@Role) or user GUID.",
        category="case",
        mcp_tool_name="assign_case",
        composed=False,
        side_effects=["write_case"],
        evidence_path="evidence/case/assign",
    )
    def assign_case(self, case_id: Union[str, int], assignee: str) -> CaseUpdateResult:
        """Executes the Assign Case workflow (to a role e.g. @Tier1 or user GUID/email)."""
        return self._assign_case_wf.execute(case_id=_normalize_case_id(case_id), assignee=assignee)

    @capability(
        capability_id="case.set_stage",
        name="Set SOAR Case Stage",
        description="Updates the lifecycle stage of a SOAR case.",
        category="case",
        mcp_tool_name="set_case_stage",
        composed=False,
        side_effects=["write_case"],
        evidence_path="evidence/case/set_stage",
    )
    def set_case_stage(self, case_id: Union[str, int], stage: str) -> CaseUpdateResult:
        """Executes the Set Case Stage workflow."""
        return self._set_case_stage_wf.execute(case_id=_normalize_case_id(case_id), stage=stage)

    @capability(
        capability_id="case.create_manual",
        name="Create Manual SOAR Case",
        description="Creates a SOAR case by hand (legacyCases:createManualCase): title, assignee (default the caller's SOAR user), environment (default 'Default Environment'), priority (INFORMATIVE, LOW, MEDIUM, HIGH, CRITICAL), reason, tags and an alert name; optionally attaches detection IDs (up to 100), for example a curated-copy retrohunt's detections. Use it for findings that did not raise an alert.",
        category="case",
        mcp_tool_name="create_manual_case",
        composed=True,
        uses=("identity.caller", "case.evidence.attach"),
        # Evidence goes only onto the case this call creates; attaching to existing cases is
        # case.evidence.attach's write ("attaches_case_evidence").
        side_effects=["create_case", "attaches_new_case_evidence"],
        kind="workflow",
        evidence_path="evidence/case/create_manual",
    )
    def create_manual_case(self, title: str, reason: str = "", assigned_user: Optional[str] = None,
                           environment: str = "Default Environment", priority: str = "MEDIUM",
                           tags: Optional[List[str]] = None, alert_name: Optional[str] = None,
                           evidence_ids: Optional[List[str]] = None, confirm: bool = False) -> ManualCaseResult:
        """Creates a manual SOAR case and optionally attaches detections. ``confirm=True`` is required."""
        return self._create_manual_case_wf.execute(title=title, reason=reason, assigned_user=assigned_user,
                                                   environment=environment, priority=priority, tags=tags,
                                                   alert_name=alert_name, evidence_ids=evidence_ids, confirm=confirm)

    @capability(
        capability_id="case.set_incident",
        name="Set SOAR Case Incident Status",
        description="Marks or unmarks a SOAR case as an incident.",
        category="case",
        mcp_tool_name="set_case_incident",
        composed=False,
        side_effects=["write_case"],
        evidence_path="evidence/case/set_incident",
    )
    def set_case_incident(self, case_id: Union[str, int], incident: bool = True) -> CaseUpdateResult:
        """Executes the Set Case Incident workflow."""
        return self._set_case_incident_wf.execute(case_id=_normalize_case_id(case_id), incident=incident)

    @capability(
        capability_id="case_alert.update",
        name="Update Case Alert",
        description="Mutates case alert attributes such as priority, or closes an alert with a reason, root cause and comment (not the last open alert of a case).",
        category="case",
        mcp_tool_name="update_case_alert",
        composed=False,
        side_effects=["write_case_alert"],
        evidence_path="evidence/case/alert_update",
    )
    def update_case_alert(
        self,
        case_id: Union[str, int],
        alert_id: str,
        priority: Optional[str] = None,
        status: Optional[str] = None,
        updates: Optional[Dict[str, Any]] = None,
        update_mask: Optional[str] = None,
        close_reason: Optional[str] = None,
        root_cause: Optional[str] = None,
        comment: Optional[str] = None,
    ) -> CaseAlertUpdateResult:
        """Executes the Update Case Alert workflow.

        ``status`` is OPEN or CLOSE (``CLOSED``/``OPENED`` are accepted). Closing an
        alert needs ``close_reason``, a ``root_cause`` configured for it, and a
        ``comment``. The last open alert of a case cannot be closed on its own; a
        ``ValueError`` then points to ``close_case``.
        """
        return self._update_case_alert_wf.execute(
            case_id=_normalize_case_id(case_id),
            alert_id=alert_id,
            priority=priority,
            status=status,
            updates=updates,
            update_mask=update_mask,
            close_reason=close_reason,
            root_cause=root_cause,
            comment=comment,
        )

    @capability(
        capability_id="case_alert.set_priority",
        name="Set Case Alert Priority",
        description="Updates the priority level of a specific case alert.",
        category="case",
        mcp_tool_name="set_case_alert_priority",
        composed=False,
        side_effects=["write_case_alert"],
        evidence_path="evidence/case/alert_set_priority",
    )
    def set_case_alert_priority(self, case_id: Union[str, int], alert_id: str, priority: str) -> CaseAlertUpdateResult:
        """Executes the Set Case Alert Priority workflow."""
        return self._set_case_alert_priority_wf.execute(case_id=_normalize_case_id(case_id), alert_id=alert_id, priority=priority)

    @capability(
        capability_id="case_alert.create_recommendation",
        name="Create Case Alert Recommendation",
        description="Initiates asynchronous generation of a Gemini AI recommendation for a case alert.",
        category="case",
        mcp_tool_name="create_case_alert_recommendation",
        composed=False,
        side_effects=["create_alert_recommendation"],
        evidence_path="evidence/case/alert_create_recommendation",
    )
    def create_case_alert_recommendation(self, case_id: Union[str, int], alert_id: str) -> CaseAlertRecommendationJob:
        """Initiates async Gemini AI recommendation generation for a case alert."""
        return self._create_case_alert_recommendation_wf.execute(case_id=_normalize_case_id(case_id), alert_id=alert_id)

    @capability(
        capability_id="case_alert.fetch_recommendation",
        name="Fetch Case Alert Recommendation",
        description="Fetches a previously generated Gemini AI recommendation for a case alert by recommendation ID.",
        category="case",
        mcp_tool_name="fetch_case_alert_recommendation",
        composed=False,
        # Explicit: "fetch_recommendation" retrieves a single addressed recommendation resource.
        kind="query",
        cardinality="single",
        evidence_path="evidence/case/alert_fetch_recommendation",
    )
    def fetch_case_alert_recommendation(self, case_id: Union[str, int], recommendation_id: str) -> CaseAlertRecommendation:
        """Fetches a previously generated Gemini AI recommendation for a case alert."""
        return self._fetch_case_alert_recommendation_wf.execute(case_id=_normalize_case_id(case_id), recommendation_id=recommendation_id)

    @capability(
        capability_id="case_alert.get_recommendation",
        name="Get Case Alert Recommendation",
        description="End-to-end workflow to trigger Gemini AI recommendation generation and poll until completion or failure.",
        category="case",
        mcp_tool_name="get_case_alert_recommendation",
        composed=True,
        uses=("case_alert.create_recommendation", "case_alert.fetch_recommendation"),
        side_effects=["creates_alert_recommendation"],
        evidence_path="evidence/case/alert_get_recommendation",
    )
    def get_case_alert_recommendation(
        self,
        case_id: Union[str, int],
        alert_id: str,
        timeout_sec: float = 30.0,
        poll_interval_sec: float = 2.0,
    ) -> CaseAlertRecommendation:
        """Executes end-to-end Gemini AI recommendation generation and polls until complete."""
        return self._get_case_alert_recommendation_wf.execute(
            case_id=_normalize_case_id(case_id),
            alert_id=alert_id,
            timeout_sec=timeout_sec,
            poll_interval_sec=poll_interval_sec,
        )

    @capability(
        capability_id="case.get_or_create_summary",
        name="Get or Create SOAR Case AI Summary",
        description="Gets or initiates generation of a Gemini AI-driven overview, reasons, and next steps for a SOAR case.",
        category="case",
        mcp_tool_name="get_or_create_case_summary",
        composed=False,
        side_effects=["create_case_summary"],
        evidence_path="evidence/case/get_or_create_summary",
    )
    def get_or_create_case_summary(self, case_id: Union[str, int]) -> CaseSummary:
        """Gets or initiates generation of a Gemini AI summary for a SOAR case."""
        return self._get_or_create_case_summary_wf.execute(case_id=_normalize_case_id(case_id))

    @capability(
        capability_id="case.get_summary",
        name="Get SOAR Case AI Summary (Polled)",
        description="Requests Gemini AI case summary and polls until generation is complete or timeout.",
        category="case",
        mcp_tool_name="get_case_summary",
        composed=True,
        uses=("case.get_or_create_summary",),
        side_effects=["creates_case_summary"],
        evidence_path="evidence/case/get_summary",
    )
    def get_case_summary(
        self,
        case_id: Union[str, int],
        timeout_sec: float = 90.0,
        poll_interval_sec: float = 3.0,
    ) -> CaseSummary:
        """Requests a Gemini AI case summary and polls until complete or timeout."""
        return self._get_case_summary_wf.execute(
            case_id=_normalize_case_id(case_id),
            timeout_sec=timeout_sec,
            poll_interval_sec=poll_interval_sec,
        )

    @capability(
        capability_id="case.remediation_plan.list",
        name="List Case Remediation Plans",
        description="Lists AI-generated agentic response / remediation plans for cases and alerts. Unfiltered lists return the oldest plans first (warned); filter by case or SIEM alert.",
        category="case",
        mcp_tool_name="list_remediation_plans",
        composed=False,
        evidence_path="evidence/case/remediation_plan_list",
    )
    def list_remediation_plans(
        self,
        case_id: Optional[Union[str, int]] = None,
        filter: Optional[str] = None,
        page_size: Optional[int] = None,
        page_token: Optional[str] = None,
    ) -> RemediationPlanBatch:
        """Lists AI-generated agentic response / remediation plans for cases or alerts."""
        return self._list_remediation_plans_wf.execute(
            case_id=case_id,
            filter=filter,
            page_size=page_size,
            page_token=page_token,
        )

    @capability(
        capability_id="alert.remediation_plan.generate",
        name="Generate Remediation Plan",
        description="Asks the Remediation Agent (REMa) for a remediation plan for a SIEM alert; returns the existing active plan if there is one, and can wait until the plan is suggested. Runs no actions.",
        category="alert",
        mcp_tool_name="generate_remediation_plan",
        composed=False,
        side_effects=["generate_remediation_plan"],
        evidence_path="evidence/alert/remediation_plan_generate",
    )
    def generate_remediation_plan(self, alert: Any, wait: bool = False,
                                  timeout_s: float = 900.0) -> RemediationPlanGenerateResult:
        """Requests a REMa plan for one alert (``remediationPlans:generate``).

        ``alert`` is a ``de_`` ID, a SOAR case alert identifier or a ``CaseAlertSummary``.
        Refused while the alert's Triage Agent investigation is pending or running. If
        the alert already has an active plan, the platform returns it (``started_new``
        is False). A new plan starts INITIALIZED; with ``wait=True`` this polls every
        15 s until it is SUGGESTED or ERROR (about 5 minutes observed). Creates a plan
        record; executes nothing.
        """
        return self._generate_remediation_plan_wf.execute(alert=alert, wait=wait, timeout_s=timeout_s)

    @capability(
        capability_id="case.remediation_plan.execute",
        name="Execute Remediation Plan Actions",
        description="Runs selected actions of a suggested REMa plan against their integrations, after checking they belong to the plan; never runs a whole plan implicitly. Returns the run summary and each action's execution record.",
        category="case",
        mcp_tool_name="execute_remediation_plan",
        composed=False,
        side_effects=["run_remediation_action"],
        evidence_path="evidence/case/remediation_plan_execute",
    )
    def execute_remediation_plan(self, plan_id: Union[str, int], action_ids: List[Union[str, int]],
                                 confirm: bool = False, allow_rerun: bool = False) -> RemediationExecuteResult:
        """Runs chosen actions of a REMa plan (``remediationPlans/{id}:execute``).

        The plan must be SUGGESTED, every ID must be an action of the plan, IDs must be
        unique, and ``confirm=True`` is required. A plan that already ran needs
        ``allow_rerun=True`` (running again repeats the actions). The SDK always sends an
        explicit list of action names: the platform runs every action of the plan when
        none are listed. Synchronous; actions change external systems and cannot be
        undone. Failures are reported per action in ``action_executions`` and ``warnings``.
        """
        return self._execute_remediation_plan_wf.execute(plan_id=plan_id, action_ids=action_ids,
                                                         confirm=confirm, allow_rerun=allow_rerun)

    @capability(
        capability_id="case.remediation_plan.actions.add",
        name="Add and Run Remediation Plan Actions",
        description="Adds analyst-chosen actions to a suggested REMa plan and runs them in the same call (the platform has no add-without-run); the integration must have a configured instance, and added actions cannot be removed.",
        category="case",
        mcp_tool_name="add_remediation_plan_actions",
        composed=False,
        side_effects=["add_remediation_action", "run_remediation_action"],
        evidence_path="evidence/case/remediation_plan_actions_add",
    )
    def add_remediation_actions(self, plan_id: Union[str, int], actions: List[Dict[str, Any]],
                                confirm: bool = False) -> RemediationExecuteResult:
        """Adds analyst actions to a REMa plan and runs them.

        Each item is ``{"integration", "action", "entities": [...], "parameters": {...},
        "instance": optional, "reasoning": optional}``. The integration must have one
        configured instance, or ``instance`` must name a configured one. The platform
        refuses actions that are not remediation actions. A configured instance is not a
        guarantee: live, instances reported as configured still failed with "Integration
        ... is not configured for the environment"; the result reports such failures. Added actions run immediately,
        are recorded as analyst actions (``ACTION_INSTANCE_CREATOR_USER``) and cannot be
        deleted. ``confirm=True`` is required.
        """
        return self._add_remediation_actions_wf.execute(plan_id=plan_id, actions=actions, confirm=confirm)

    @capability(
        capability_id="case.remediation_plan.executions.list",
        name="List Remediation Action Executions",
        description="Lists execution records of a REMa plan's actions (state, result message, plan run), latest per action or the full history.",
        category="case",
        mcp_tool_name="list_remediation_action_executions",
        cardinality="bounded",
        evidence_path="evidence/case/remediation_plan_executions",
    )
    def list_remediation_action_executions(self, plan_id: Union[str, int],
                                           action_id: Optional[Union[str, int]] = None,
                                           include_all_executions: bool = False) -> List[RemediationActionExecution]:
        """Execution records of one action, or of every action of the plan, ordered by plan run."""
        return self._list_remediation_action_executions_wf.execute(
            plan_id=plan_id, action_id=action_id, include_all_executions=include_all_executions)

    @capability(
        capability_id="case.remediation_plan.get",
        name="Get Case Remediation Plan",
        description="Fetches a specific AI-generated agentic response / remediation plan by plan ID or resource name.",
        category="case",
        mcp_tool_name="get_remediation_plan",
        composed=False,
        evidence_path="evidence/case/remediation_plan_get",
    )
    def get_remediation_plan(self, plan_id: Union[str, int]) -> RemediationPlan:
        """Fetches a specific AI-generated agentic response / remediation plan by ID."""
        return self._get_remediation_plan_wf.execute(plan_id=str(plan_id))

    @capability(
        capability_id="case.agentic_response_plan.get",
        name="Get Agentic Response Plan",
        description="Resolves an AI-driven agentic response plan by either case ID or plan ID.",
        category="case",
        mcp_tool_name="get_agentic_response_plan",
        composed=True,
        uses=("case.remediation_plan.list", "case.remediation_plan.get"),
        evidence_path="evidence/case/remediation_plan_get",
    )
    def get_agentic_response_plan(
        self,
        case_id: Optional[Union[str, int]] = None,
        plan_id: Optional[Union[str, int]] = None,
    ) -> Optional[RemediationPlan]:
        """Resolves an AI-generated agentic response plan by either case ID or plan ID."""
        return self._get_agentic_response_plan_wf.execute(case_id=case_id, plan_id=plan_id)

    def get_agentic_response_plans(
        self,
        case_id: Optional[Union[str, int]] = None,
        filter: Optional[str] = None,
        page_size: Optional[int] = None,
        page_token: Optional[str] = None,
    ) -> RemediationPlanBatch:
        """Alias for list_remediation_plans."""
        return self.list_remediation_plans(
            case_id=case_id,
            filter=filter,
            page_size=page_size,
            page_token=page_token,
        )

    @capability(
        capability_id="case.remediation_plan.actions.list",
        name="List Remediation Plan Actions",
        description=(
            "Lists every action in one Remediation Agent (REMa) plan (AI-suggested or analyst-added) "
            "with target entities, parameters, reasoning, status and risk score, plus the plan's "
            "case/alert context and, by default, whether each action's integration instance exists "
            "and is reported configured, and each action's latest execution result. Not the actions "
            "available in the environment."
        ),
        category="case",
        mcp_tool_name="list_remediation_plan_actions",
        composed=False,
        # Explicit: scoped to one plan by the required plan_id (largest live plan sampled
        # had 8 actions), so it is bounded rather than filter-gated.
        cardinality="bounded",
        evidence_path="evidence/case/remediation_plan_actions",
    )
    def list_remediation_plan_actions(
        self,
        plan_id: Union[str, int],
        include_instance_status: bool = True,
        include_last_execution: bool = True,
    ) -> RemediationPlanActionBatch:
        """Lists the actions of one remediation plan.

        Always returns every action: the server ignores page tokens and a page size
        drops actions without notice. A plan ID that does not exist raises the
        server's 404 (``SecOpsApiError``) rather than returning an empty result.

        Args:
            plan_id: positive integer plan ID or plan resource name.
            include_instance_status: annotate each action with ``instance_found``,
                ``instance_configured``, ``instance_environment`` and ``runnable``
                (instance exists and the instances API reports it configured). Costs one
                instances call. ``runnable`` is not a guarantee: live, actions on instances
                reported configured still failed with "Integration ... is not configured
                for the environment".
            include_last_execution: annotate each action with ``last_execution_state`` and
                ``last_execution_message`` from its latest execution, the real outcome.
                Costs one executions call.
        """
        return self._list_remediation_plan_actions_wf.execute(
            plan_id=plan_id,
            include_instance_status=include_instance_status,
            include_last_execution=include_last_execution,
        )

    def list_remediation_actions(
        self,
        plan_id: Union[str, int],
        page_size: Optional[int] = None,
        page_token: Optional[str] = None,
    ) -> List[RemediationAction]:
        """Deprecated alias: use list_remediation_plan_actions (returns a batch with plan context).

        Returns every action as a plain list. ``page_size`` and ``page_token`` are
        ignored (the server does not paginate this endpoint) and trigger a warning.
        """
        if page_size is not None or page_token is not None:
            warnings.warn(
                "list_remediation_actions: page_size/page_token are ignored; all actions are returned. "
                "Use list_remediation_plan_actions().",
                DeprecationWarning,
                stacklevel=2,
            )
        batch = self.list_remediation_plan_actions(plan_id, include_instance_status=False)
        return list(batch.actions)

    def get_remediation_action(
        self,
        plan_id: Union[str, int],
        action_id: Union[str, int],
    ) -> RemediationAction:
        """Fetches an individual remediation action from a remediation plan."""
        return self._get_remediation_action_wf.execute(plan_id=plan_id, action_id=action_id)

    @capability(
        capability_id="investigation.tina.list",
        name="List Gemini TINA Investigations",
        description="Lists and paginates autonomous Gemini Triage & Investigation Agent (TINA) investigations with verdicts and metadata.",
        category="investigation",
        mcp_tool_name="list_tina_investigations",
        evidence_path="evidence/investigation/tina_list",
    )
    def list_tina_investigations(
        self,
        page_size: int = 100,
        page_token: Optional[str] = None,
        filter: Optional[str] = None,
        order_by: Optional[str] = "start_time desc",
    ) -> TinaInvestigationBatch:
        """Lists Gemini TINA investigations with pagination and optional filtering."""
        return self._list_tina_investigations_wf.execute(
            page_size=page_size,
            page_token=page_token,
            filter=filter,
            order_by=order_by,
        )

    @capability(
        capability_id="investigation.tina.get",
        name="Get Gemini TINA Investigation",
        description="Retrieves a complete Gemini TINA investigation report including verdict, summary, confidence, and all executed reasoning and search steps.",
        category="investigation",
        mcp_tool_name="get_tina_investigation",
        evidence_path="evidence/investigation/tina_get",
    )
    def get_tina_investigation(self, investigation_id: Union[str, int]) -> TinaInvestigation:
        """Retrieves a specific Gemini TINA investigation by ID or resource name."""
        return self._get_tina_investigation_wf.execute(investigation_id=str(investigation_id))

    @capability(
        capability_id="alert.tina.latest",
        name="Get Latest Gemini TINA Investigation for Alert",
        description="Retrieves the most recent Gemini TINA investigation associated with a specific alert ID.",
        category="investigation",
        mcp_tool_name="get_alert_latest_tina_investigation",
        evidence_path="evidence/investigation/tina_alert_latest",
    )
    def get_alert_latest_tina_investigation(self, alert_id: Any) -> Optional[TinaInvestigation]:
        """Retrieves the latest Gemini TINA investigation for an alert.

        ``alert_id`` is a SIEM alert ID (``de_``/``sa_``), a SOAR case alert identifier, a
        ``CaseAlertSummary`` (its ``siem_alert_id``) or a raw case alert dict.
        """
        return self._get_alert_latest_tina_investigation_wf.execute(alert_id=alert_id)

    @capability(
        capability_id="investigation.trigger",
        name="Trigger Triage Agent Investigation",
        description=(
            "Starts a manual Gemini Triage Agent investigation on a SIEM alert (de_ ID, SOAR case alert identifier, or CaseAlertSummary); refuses while one is running, optionally waits for the verdict. Writes the investigation ID back to the alert's feedback."
        ),
        category="investigation",
        mcp_tool_name="trigger_investigation",
        composed=False,
        side_effects=["trigger_investigation"],
        evidence_path="evidence/investigation/trigger",
    )
    def trigger_investigation(
        self,
        alert: Any,
        wait: bool = False,
        timeout_s: float = 900.0,
    ) -> TinaTriggerResult:
        """Starts a manual Triage Agent (TINA) investigation on one alert.

        ``alert`` may be a SIEM alert ID (``de_<uuid>``), a SOAR case alert
        identifier (it embeds ``_DE_<UUID>__``), or a ``CaseAlertSummary``.

        Raises ``ValueError`` if the alert's latest investigation is still pending
        or in progress. A completed earlier investigation does not block; it is
        reported in ``warnings`` and the ``previous_*`` fields.

        With ``wait=False`` (default) the result holds the new investigation in
        ``STATUS_PENDING``. With ``wait=True`` it polls every 10 s until the
        investigation finishes or ``timeout_s`` passes (``timed_out`` is then set).
        Observed live: about 72 s to complete.

        Side effect: the investigation cannot be cancelled, and the platform
        records its ID in the SIEM alert's feedback summary and history.
        """
        return self._trigger_tina_investigation_wf.execute(alert=alert, wait=wait, timeout_s=timeout_s)

    @capability(
        capability_id="alert.enrichment_actions.list",
        name="List Alert Enrichment Actions",
        description="Lists the SOAR enrichment actions configured for a SIEM alert's environment, with parameters, descriptions and supported entity types.",
        category="alert",
        mcp_tool_name="fetch_enrichment_actions",
        # Scoped to one alert's environment (a handful of configured enrichment actions).
        cardinality="bounded",
        agent={"tenant_read_only": True},
        evidence_path="evidence/alert/enrichment_actions/list",
    )
    def list_enrichment_actions(self, alert: Any) -> EnrichmentCatalog:
        """Enrichment actions available for one SIEM alert (``enrichmentAgent:fetchActions``).

        ``alert`` is a ``de_`` ID, a SOAR case alert identifier or a ``CaseAlertSummary``.
        Only actions categorised as enrichment and configured for the alert's environment
        are returned. Each action carries its parameters (with mandatory flags and
        defaults), its full description and its supported entity types, so no separate
        details call is needed.
        """
        return self._list_enrichment_actions_wf.execute(alert=alert)

    @capability(
        capability_id="alert.enrich",
        name="Run Alert Enrichment Actions",
        description="Runs SOAR enrichment actions on a SIEM alert's entities after checking each against the alert's enrichment catalog, entity types and parameters; returns a status and result per action.",
        category="alert",
        mcp_tool_name="execute_actions",
        composed=False,
        side_effects=["run_integration_action"],
        evidence_path="evidence/alert/enrich",
    )
    def enrich_alert(self, alert: Any, actions: List[Dict[str, Any]], confirm: bool = False) -> EnrichmentRunResult:
        """Runs enrichment actions on a SIEM alert (``enrichmentAgent:executeActions``).

        Each item of ``actions`` is ``{"integration": ..., "action": ..., "entities": [...],
        "parameters": {...}}``. Before the call, every action must be in the alert's
        enrichment catalog, target entities must be in the alert and of a supported type
        (actions without entity types take none), parameter names must exist and mandatory
        ones without a default must be given. Values are sent as strings (booleans as
        ``"true"``/``"false"``). ``confirm=True`` is required.

        The call is synchronous. Side effects: actions call their integrations (for
        example a Whois lookup) and can update or create SOAR entities; check each
        action's parameters, such as ``Create Entities``.
        """
        return self._run_enrichment_actions_wf.execute(alert=alert, actions=actions, confirm=confirm)

    @capability(
        capability_id="alert.investigate",
        name="SOAR Security Alert Deep Investigation",
        description="Retrieves a SOAR case alert with its involved entities and, by default, the detection's enriched UDM events from the linked SIEM alert.",
        category="alert",
        mcp_tool_name="investigate_alert",
        composed=True,
        agent={"tenant_read_only": True},
        evidence_path="evidence/alert/investigate",
    )
    def investigate_alert(
        self,
        alert_name: Optional[str] = None,
        case_id: Optional[Union[str, int]] = None,
        alert_id: Optional[Union[str, int]] = None,
        include_events: bool = True,
    ) -> AlertInvestigation:
        """Executes the Alert Deep-Dive Investigation workflow.

        Address the alert by its SOAR resource name (``CaseAlertSummary.name``) or by
        ``case_id`` plus the numeric case-alert ID (``CaseAlertSummary.case_alert_id``).
        ``CaseAlertSummary.alert_id`` is the external SIEM identifier and is rejected
        with an explanatory ``ValueError``.

        With ``include_events`` (default) the detection's UDM events are read from the
        linked SIEM alert (``de_`` ID taken from the case alert identifier) into
        ``associated_events`` as ``{"label", "id", "event"}``, ``event`` being the
        enriched UDM event. If that fails, or the alert is not a SIEM detection, the
        alert and entities are still returned and ``events_error`` says why.
        """
        return self._investigate_alert_wf.execute(
            alert_name=_resolve_case_alert_name(alert_name, case_id, alert_id),
            include_events=include_events,
        )

    @capability(
        capability_id="case.search",
        name="SOAR Case Search & Multi-Facet Filtering",
        description="Searches, lists, and filters SOAR cases across time ranges, status, priority, and stages.",
        category="case",
        mcp_tool_name="search_cases",
        composed=False,
        evidence_path="evidence/case/search",
    )
    def search_cases(
        self,
        query: Union[CaseSearchQuery, str] = "",
        start_time: Optional[Any] = None,
        end_time: Optional[Any] = None,
        tags: Optional[Union[List[str], str]] = None,
        priorities: Optional[Union[List[Union[str, CasePriority]], str, CasePriority]] = None,
        stages: Optional[Union[List[str], str]] = None,
        environments: Optional[Union[List[str], str]] = None,
        assigned_users: Optional[Union[List[str], str]] = None,
        is_important: Optional[bool] = None,
        page_size: int = 50,
        page_number: int = 0,
    ) -> CaseSearchBatch:
        """Executes the SOAR Case Search workflow.

        NOTE (SecOps nuance): the ``query`` string maps to the legacy ``title`` field,
        which is a *prefixed query DSL*, not a plain title-substring match. A bare term
        (e.g. a raw hash) will return zero results. Prefix the term using the closed
        vocabulary in :class:`CaseSearchPrefix` -- e.g. ``"Entity:<sha256>"``,
        ``"AlertName:<name>"``, ``"CaseIds:<id>"``, ``"TicketIds:<id>"``, ``"Port:<n>"``.
        For entity-driven lookups prefer :meth:`search_cases_by_entity`.
        """
        if isinstance(query, CaseSearchQuery):
            return self._search_cases_wf.execute(query)
        norm_priorities = [priorities] if isinstance(priorities, (str, CasePriority)) else (priorities or [])
        p_strings = _filter_priorities(norm_priorities)
        norm_tags = [tags] if isinstance(tags, str) else (tags or [])
        norm_stages = [stages] if isinstance(stages, str) else (stages or [])
        norm_envs = [environments] if isinstance(environments, str) else (environments or [])
        norm_users = [assigned_users] if isinstance(assigned_users, str) else (assigned_users or [])
        q = CaseSearchQuery(
            query_text=query,
            start_time=start_time,
            end_time=end_time,
            tags=norm_tags,
            priorities=p_strings,
            stages=norm_stages,
            environments=norm_envs,
            assigned_users=norm_users,
            is_important=is_important,
            page_size=page_size,
            page_number=page_number,
        )
        return self._search_cases_wf.execute(q)

    def search_cases_by_entity(
        self,
        entity_value: str,
        start_time: Optional[Any] = None,
        end_time: Optional[Any] = None,
        environments: Optional[Union[List[str], str]] = None,
        page_size: int = 50,
        page_number: int = 0,
    ) -> CaseSearchBatch:
        """Finds cases involving a given entity value (IP, hash, user, domain, etc.).

        Thin, discoverable wrapper over :meth:`search_cases` that applies the
        ``Entity:`` prefix required by the case-search DSL. This is the canonical
        "prior/similar cases by entity" lookup.

        Example::

            batch = engine.search_cases_by_entity(
                "2FDA6E766E1B5263D7D957F2FCC998C438BD92C7B7E566E6D31872C254FA88BB")
            print(batch.total_count)  # cases involving this file hash
        """
        return self.search_cases(
            query=CaseSearchPrefix.ENTITY.apply(entity_value),
            start_time=start_time,
            end_time=end_time,
            environments=environments,
            page_size=page_size,
            page_number=page_number,
        )

    @capability(
        capability_id="case.list",
        name="SOAR Case Listing (Exact Status Filter)",
        description="Lists SOAR cases from the native cases collection with exact open/closed status, environment, priority, stage, assignee, important and incident filters, no time window, paginated up to a caller bound.",
        category="case",
        mcp_tool_name="list_cases",
        composed=False,
        evidence_path="discovery/observations/04_case_list_native_collection.md",
    )
    def list_cases(
        self,
        status: Optional[Union[str, CaseStatus]] = None,
        environments: Optional[Union[List[str], str]] = None,
        priorities: Optional[Union[List[Union[str, CasePriority]], str, CasePriority]] = None,
        stages: Optional[Union[List[str], str]] = None,
        assignees: Optional[Union[List[str], str]] = None,
        is_important: Optional[bool] = None,
        is_incident: Optional[bool] = None,
        filter: Optional[str] = None,
        order_by: Optional[str] = "createTime desc",
        max_results: Optional[int] = None,
        page_size: Optional[int] = None,
    ) -> CaseListBatch:
        """Lists cases from the native cases collection with exact server-side filters.

        Prefer this over :meth:`search_cases` when you need an exact open/closed
        status filter or cases regardless of age: the legacy search has no status
        filter and is bounded by a time window, so long-lived open cases are
        invisible to it. Use :meth:`search_cases` for keyword / ``Entity:`` /
        ``AlertName:`` DSL queries and tag filters, which this endpoint lacks.

        Args:
            status: ``"OPENED"``/``"OPEN"``/``CaseStatus.OPEN`` or the CLOSED forms.
            environments, priorities, stages, assignees: one value or a list;
                values within a facet are OR-ed, facets are AND-ed. Priorities
                accept ``CasePriority``, ``"HIGH"`` or ``"PRIORITY_HIGH"``
                (``INFO`` is also valid server-side).
            is_important / is_incident: exact boolean filters.
            filter: raw server filter AND-ed with the typed facets, e.g.
                ``'createTime > 1791000000000'`` (epoch millis, unquoted).
            order_by: e.g. ``"createTime desc"`` (default), ``"updateTime desc"``,
                ``"priority desc"``; unknown fields raise HTTP 400.
            max_results: upper bound on cases fetched across pages.
            page_size: per-request size, 1..1000 (server maximum is 1000).

            Bounds: with neither set, up to 1000 cases are fetched. ``page_size``
            alone returns at most one page (``list_cases(page_size=10)`` gives
            10 cases, not 1000 in pages of 10). ``max_results`` alone fetches up
            to that many, requesting no more than needed per page. Set both to
            page through a larger listing with a smaller request size.

        Returns:
            :class:`CaseListBatch` with ``cases`` (:class:`CaseListItem`),
            ``total_count`` (server ``totalSize`` for the filter),
            ``next_page_token`` (set when ``max_results`` cut the listing short)
            and ``provenance``.

        Example::

            batch = engine.list_cases(status="OPENED", environments="Demoverse", max_results=5000)
            print(batch.total_count, len(batch.cases))
        """
        if max_results is None:
            max_results = page_size if page_size is not None else 1000
        if page_size is None:
            page_size = min(max_results, 1000) if isinstance(max_results, int) and max_results > 0 else 1000
        return self._list_cases_wf.execute(
            status=status,
            environments=environments,
            priorities=priorities,
            stages=stages,
            assignees=assignees,
            is_important=is_important,
            is_incident=is_incident,
            raw_filter=filter,
            order_by=order_by,
            max_results=max_results,
            page_size=page_size,
        )

    @capability(
        capability_id="case.triage",
        name="Triage Single Case",
        description="End-to-end single case triage: deep investigation, Gemini AI summary, each alert's latest Gemini investigation verdict, title and entity precedent correlation, novelty assessment, and stage transitions.",
        category="case",
        mcp_tool_name="triage_case",
        composed=True,
        uses=("case.investigate", "case.get_summary", "case.search", "alert.tina.latest"),
        side_effects=["updates_case_stage", "writes_case_comment", "creates_case_summary"],
        evidence_path="discovery/observations/03_case_triage_first_touch.md",
    )
    def triage_case(
        self,
        case_id: Union[str, int],
        fetch_summary: bool = True,
        search_precedents: bool = True,
        summary_timeout_sec: float = 15.0,
        apply_stage_update: bool = False,
        post_comment: bool = False,
        include_tina: bool = True,
    ) -> CaseTriageAssessment:
        """Executes full analyst triage workflow for a single specific case (`case.triage`).

        Runs deep case investigation (alerts, entities, comments), retrieves Gemini AI
        summary, performs historical title and entity precedent correlation, evaluates
        novelty vs repeat pattern, and optionally updates stage or posts triage audit comments.
        """
        cid = _normalize_case_id(case_id)
        return self._case_triage_wf.execute(
            case_id=cid,
            fetch_summary=fetch_summary,
            search_precedents=search_precedents,
            summary_timeout_sec=summary_timeout_sec,
            apply_stage_update=apply_stage_update,
            post_comment=post_comment,
            include_tina=include_tina,
        )

    @capability(
        capability_id="case.ai_investigate",
        name="Autonomous AI Case Investigation",
        description="Executes deep AI-driven case investigation: fetches AI summary, extracts network and user indicators, runs automated UDM searches across Chronicle event logs, and assesses enterprise impact.",
        category="case",
        mcp_tool_name="ai_investigate_case",
        composed=True,
        uses=("case.investigate", "case.get_summary", "search.udm", "case.comment", "case.set_incident"),
        side_effects=["creates_case_summary", "writes_case_comment", "sets_incident_flag", "changes_alert_priority"],
        evidence_path="discovery/observations/03_case_triage_first_touch.md",
    )
    def ai_investigate_case(
        self,
        case_id: Union[str, int],
        hunt_lookback_days: int = 14,
        hunt_receive_limit: int = 50,
        summary_timeout_sec: float = 90.0,
        escalate_incident: bool = False,
        escalate_alert_priority: Optional[str] = None,
        post_comment: bool = False,
        dry_run: bool = False,
        escalate_only_on_findings: bool = False,
    ) -> CaseAiInvestigationResult:
        """Executes deep autonomous AI investigation and UDM threat hunting on a case (`case.ai_investigate`).

        Fetches case workspace, polls Gemini AI summary, extracts network/user/file indicators,
        executes retrospective Chronicle UDM threat hunting across enterprise events, and
        optionally escalates incident status and posts a formatted investigation report.
        """
        cid = _normalize_case_id(case_id)
        return self._case_ai_investigate_wf.execute(
            case_id=cid,
            hunt_lookback_days=hunt_lookback_days,
            hunt_receive_limit=hunt_receive_limit,
            summary_timeout_sec=summary_timeout_sec,
            escalate_incident=escalate_incident,
            escalate_alert_priority=escalate_alert_priority,
            post_comment=post_comment,
            dry_run=dry_run,
            escalate_only_on_findings=escalate_only_on_findings,
        )

    @capability(
        capability_id="entity.identities.resolve",
        name="Resolve Case Entity Identities",
        description="Groups a case's involved entities into real-world identities (person, host, IP, resource, file) using the Entity Context Graph's merged records, with SecOps alias priority for the canonical key; reports skipped entities (noisy, shared local accounts, not pivotable) and lookup errors. Read-only; bounded lookups for quota.",
        category="entity",
        mcp_tool_name="resolve_case_identities",
        composed=True,
        uses=("case.investigate", "entity.summarize", "entity.search_udm"),
        evidence_path="evidence/entity/identities",
    )
    def resolve_case_identities(self, case_id: Union[str, int], lookback_days: int = 30,
                                use_ecg: bool = True) -> IdentityResolution:
        """Resolves a case's involved entities into identity groups (``entity.identities.resolve``).

        One person can appear as a display name, a userid and an email; one host as a short
        name in two cases. Groups are confirmed against the Entity Context Graph
        (``summarizeEntity`` and an entity graph search for users, a graph search for hosts)
        over ``lookback_days`` (at least the case creation time minus 7 days). Use
        ``scope_forms(group)`` from ``engine.workflows.entity_identity`` to get every alias
        and case variant to query. Coverage over speed: expect about 10-35 s per case.
        """
        return self._resolve_identities_wf.execute(case_id=_normalize_case_id(case_id),
                                                   lookback_days=lookback_days, use_ecg=use_ecg)

    @capability(
        capability_id="incident.scope",
        name="Scope Incident Blast Radius",
        description="Builds a case's blast radius from its resolved identities: hosts each user acted on or was targeted on, users on and reaching each host, hosts seen with each IP (first/last seen, event counts, over every alias and case variant), counterparts not yet in the case, open cases sharing identities, and alerts whose playbook waits on a person. Read-only; bounded queries; 7-day window.",
        category="case",
        mcp_tool_name="scope_incident",
        composed=True,
        uses=("entity.identities.resolve", "search.udm.aggregate", "case.search", "case.investigate"),
        evidence_path="evidence/incident/scope",
    )
    def scope_incident(self, case_id: Union[str, int], lookback_hours: int = 168,
                       include_related_cases: bool = True) -> IncidentScope:
        """Blast radius of a case (``incident.scope``).

        Resolves the case's entities into identities, then aggregates telemetry over every
        alias of each identity (UDM equality is case-sensitive and an event is only findable
        by the alias written on it). ``new_users`` / ``new_hosts`` are counterparts seen in
        telemetry that are not identities of the case: the leads for widening the incident.
        ``lookback_hours`` is capped at 168 (aggregate limit). Expect 30-90 s per case.
        """
        return self._incident_scope_wf.execute(case_id=_normalize_case_id(case_id),
                                               lookback_hours=lookback_hours,
                                               include_related_cases=include_related_cases)

    @capability(
        capability_id="case.timeline",
        name="Get Case Chronological Timeline",
        description="Synthesizes a chronologically ordered event timeline across Case Creation, Alert Detections, Playbook Milestones, Analyst Comments, and Case Updates.",
        category="case",
        mcp_tool_name="get_case_timeline",
        composed=True,
        uses=("case.investigate",),
        evidence_path="discovery/observations/03_case_triage_first_touch.md",
    )
    def get_case_timeline(self, case_id: Union[str, int]) -> CaseTimeline:
        """Constructs a unified, chronologically sorted timeline of events and milestones in a case (`case.timeline`)."""
        cid = _normalize_case_id(case_id)
        return self._get_case_timeline_wf.execute(case_id=cid)

    @capability(
        capability_id="case.orchestrate_triage",
        name="Orchestrate Case Triage",
        description="Batched retrieval, parallel investigation, and automated initial triage assessment for SOAR cases.",
        category="case",
        mcp_tool_name="orchestrate_case_triage",
        composed=True,
        uses=("case.search", "case.investigate", "case.get_summary"),
        side_effects=["creates_case_summary"],
        evidence_path="discovery/observations/03_case_triage_first_touch.md",
    )
    def orchestrate_case_triage(
        self,
        case_ids: Optional[Union[List[Union[str, int]], str, int]] = None,
        limit: int = 5,
        open_only: bool = True,
        query_text: str = "",
        priorities: Optional[Union[List[Union[str, CasePriority]], str, CasePriority]] = None,
        stages: Optional[Union[List[str], str]] = None,
        tags: Optional[Union[List[str], str]] = None,
        environments: Optional[Union[List[str], str]] = None,
        assigned_users: Optional[Union[List[str], str]] = None,
        is_important: Optional[bool] = None,
        page_number: int = 0,
        search_precedents: bool = True,
        fetch_summary: bool = False,
        include_tina: bool = True,
    ) -> CaseTriageBatch:
        """Executes the Case Orchestrate Triage workflow (`case.orchestrate_triage`).

        Batched retrieval, parallel deep multi-resource investigation, precedent correlation,
        and automated triage scoring & subagent prompt synthesis for SOAR cases.
        """
        if case_ids is not None:
            if isinstance(case_ids, (str, int)):
                norm_case_ids = [_normalize_case_id(case_ids)]
            else:
                norm_case_ids = [_normalize_case_id(c) for c in case_ids]
        else:
            norm_case_ids = None

        norm_priorities = [priorities] if isinstance(priorities, (str, CasePriority)) else (priorities or [])
        p_strings = _filter_priorities(norm_priorities) if priorities is not None else None
        norm_tags = [tags] if isinstance(tags, str) else tags
        norm_stages = [stages] if isinstance(stages, str) else stages
        norm_envs = [environments] if isinstance(environments, str) else environments
        norm_users = [assigned_users] if isinstance(assigned_users, str) else assigned_users

        return self._orchestrate_case_triage_wf.execute(
            case_ids=norm_case_ids,
            limit=limit,
            open_only=open_only,
            query_text=query_text,
            priorities=p_strings,
            stages=norm_stages,
            tags=norm_tags,
            environments=norm_envs,
            assigned_users=norm_users,
            is_important=is_important,
            page_number=page_number,
            search_precedents=search_precedents,
            fetch_summary=fetch_summary,
            include_tina=include_tina,
        )

    def get_case_filter_values(
        self,
        filter_type: str,
        search_term: str = "",
        limit: int = 20,
    ) -> List[str]:
        """Retrieves facet filter suggestions for cases."""
        return self.adapter.get_case_filter_values(
            filter_type=filter_type,
            search_term=search_term,
            limit=limit,
        )
