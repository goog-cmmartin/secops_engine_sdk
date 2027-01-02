"""Engine mixin: Detection rules, deployments, errors, health, decay, conflicts."""

from typing import Any, Dict, List, Optional, Union


from secops_engine_sdk.engine.domain import (
    RuleValidationResult,
    RuleDeployment,
    RuleDeploymentListResult,
    RuleExecutionErrorListResult,
    RuleDetail,
    RuleListResult,
    RuleRevisionListResult,
    RuleHealthReport,
)
from secops_engine_sdk.engine.parsing import parse_id_list, parse_strict_bool
from secops_engine_sdk.engine.workflows.detection_tuning import (
    QueryRuleCaseEnvironmentsWorkflow,
)
from secops_engine_sdk.engine.workflows.detection_rules import (
    ListRulesWorkflow,
    GetRuleWorkflow,
    VerifyRuleWorkflow,
    CreateRuleWorkflow,
    PatchRuleWorkflow,
    DeleteRuleWorkflow,
    ListRuleRevisionsWorkflow,
    ListRuleDeploymentsWorkflow,
    GetRuleDeploymentWorkflow,
    UpdateRuleDeploymentWorkflow,
    ListRuleErrorsWorkflow,
)
from secops_engine_sdk.engine.workflows.rule_health import AuditRuleHealthWorkflow
from secops_engine_sdk.engine.workflows.rule_decay import (
    AuditRuleDecayWorkflow,
    QueryRuleDetectionCountsWorkflow,
    QueryRuleDetectionSeriesWorkflow,
)
from secops_engine_sdk.engine.domain import RuleDecayReport
from secops_engine_sdk.engine.domain import (
    RuleCaseEnvironmentResult,
    RuleDetectionSeriesResult,
)
from secops_engine_sdk.engine.workflows.rule_conflict import (
    AuditRuleConflictWorkflow,
    BatchAuditRuleConflictsWorkflow,
    FindSimilarRulesWorkflow,
    SyncRuleEmbeddingsWorkflow,
)
from secops_engine_sdk.engine.domain import (
    RuleConflictAuditResult,
    BatchRuleConflictAuditResult,
    RuleAuditReport,
)
from secops_engine_sdk.engine.workflows.rule_audit import AuditRulesWorkflow
from secops_engine_sdk.engine.workflows.rule_detections import ListRuleDetectionsWorkflow
from secops_engine_sdk.engine.domain import RuleDetectionBatch
from secops_engine_sdk.engine.domain import (
    RuleCoverageResult,
    RuleGenerateResult,
    SyntheticEvent,
    SyntheticEventsResult,
    TdoGenerateResult,
    ThreatDetectionOpportunity,
)
from secops_engine_sdk.engine.workflows.detection_engineering import (
    DEFAULT_MAX_THREAT_CHARS,
    EvaluateRuleCoverageWorkflow,
    GenerateRulesWorkflow,
    GenerateSyntheticEventsWorkflow,
    GenerateTdoWorkflow,
)
from datetime import datetime
from secops_engine_sdk.engine.domain.retrohunts import Retrohunt, RetrohuntResult
from secops_engine_sdk.engine.facade._base import capability
from secops_engine_sdk.engine.workflows.retrohunts import RetrohuntWorkflow
from secops_engine_sdk.engine.domain.curated_copy import (
    ContentHubRule,
    CuratedCopy,
    CuratedCopyPlan,
    CuratedCopyRetrohunt,
)
from secops_engine_sdk.engine.workflows.curated_rule_copy import CuratedRuleCopyWorkflow


def _log_type_display_names(engine: Any) -> Dict[str, str]:
    names: Dict[str, str] = {}
    token: Optional[str] = None
    while True:
        page = engine.adapter.list_log_types(page_size=1000, page_token=token)
        for lt in page.get("logTypes") or []:
            names[str(lt.get("name", "")).rsplit("/", 1)[-1]] = lt.get("displayName") or ""
        token = page.get("nextPageToken")
        if not token:
            return names


def _rule_name(engine: Any, rule_id: str) -> Optional[str]:
    ref = rule_id.rsplit("/", 1)[-1]
    if ref.startswith("ur_"):
        return engine.get_curated_rule(ref).rule.title
    return engine.get_rule(ref).display_name


class RulesMixin:
    """Detection rules, deployments, errors, health, decay, conflicts."""

    _WORKFLOWS = {
        "_curated_copy_wf": lambda e: CuratedRuleCopyWorkflow(e),
        "_generate_tdo_wf": lambda e: GenerateTdoWorkflow(
            e.adapter,
            ingested_display_names=lambda hours: {s.product_source for s in e.query_product_source_stats(lookback_hours=hours).stats},
            log_type_display_names=lambda: _log_type_display_names(e),
        ),
        "_generate_synthetic_events_wf": lambda e: GenerateSyntheticEventsWorkflow(e.adapter),
        "_evaluate_rule_coverage_wf": lambda e: EvaluateRuleCoverageWorkflow(e.adapter, rule_name_lookup=lambda r: _rule_name(e, r)),
        "_generate_rules_wf": lambda e: GenerateRulesWorkflow(e.adapter, verify=e.verify_rule),
        "_rule_case_environments_wf": lambda e: QueryRuleCaseEnvironmentsWorkflow(e.adapter),
        "_list_rules_wf": lambda e: ListRulesWorkflow(e.adapter),
        "_get_rule_wf": lambda e: GetRuleWorkflow(e.adapter),
        "_verify_rule_wf": lambda e: VerifyRuleWorkflow(e.adapter),
        "_create_rule_wf": lambda e: CreateRuleWorkflow(e.adapter),
        "_patch_rule_wf": lambda e: PatchRuleWorkflow(e.adapter),
        "_delete_rule_wf": lambda e: DeleteRuleWorkflow(e.adapter),
        "_list_rule_revisions_wf": lambda e: ListRuleRevisionsWorkflow(e.adapter),
        "_list_rule_deployments_wf": lambda e: ListRuleDeploymentsWorkflow(e.adapter),
        "_get_rule_deployment_wf": lambda e: GetRuleDeploymentWorkflow(e.adapter),
        "_update_rule_deployment_wf": lambda e: UpdateRuleDeploymentWorkflow(e.adapter),
        "_list_rule_errors_wf": lambda e: ListRuleErrorsWorkflow(e.adapter),
        "_list_rule_detections_wf": lambda e: ListRuleDetectionsWorkflow(e.adapter),
        "_audit_rule_health_wf": lambda e: AuditRuleHealthWorkflow(e.adapter),
        "_audit_rule_decay_wf": lambda e: AuditRuleDecayWorkflow(e.adapter),
        "_query_rule_detection_counts_wf": lambda e: QueryRuleDetectionCountsWorkflow(e.adapter),
        "_query_rule_detection_series_wf": lambda e: QueryRuleDetectionSeriesWorkflow(e.adapter),
        "_audit_rule_conflict_wf": lambda e: AuditRuleConflictWorkflow(e.adapter),
        "_batch_audit_rule_conflicts_wf": lambda e: BatchAuditRuleConflictsWorkflow(e.adapter),
        "_find_similar_rules_wf": lambda e: FindSimilarRulesWorkflow(e.adapter),
        "_sync_rule_embeddings_wf": lambda e: SyncRuleEmbeddingsWorkflow(e.adapter),
        "_audit_rules_wf": lambda e: AuditRulesWorkflow(e.adapter),
        "_retrohunt_wf": lambda e: RetrohuntWorkflow(e.adapter, get_deployment=e.get_rule_deployment,
                                                     list_detections=e.list_rule_detections),
    }

    @capability(
        capability_id="rule.retrohunt.run",
        name="Run Retrohunt",
        description="Runs a custom rule's current version over a past window (last N hours, or start and end) to test it against history. Waits up to wait_s (default 120, at most 600) and, when done, counts the rule version's detections in the window and how many the retrohunt created. On a rule with alerting on, retrohunt detections can raise alerts and SOAR cases (warned). Curated rules cannot be retrohunted.",
        category="rule",
        mcp_tool_name="run_retrohunt",
        composed=False,
        side_effects=["run_retrohunt", "may_raise_alerts"],
        evidence_path="evidence/rule/retrohunt_run",
    )
    def run_retrohunt(self, rule: str, hours: Optional[float] = None, start_time: Optional[datetime] = None,
                      end_time: Optional[datetime] = None, confirm: bool = False, wait_s: int = 120) -> RetrohuntResult:
        """Starts a retrohunt for a custom rule (``ru_<uuid>``). ``confirm=True`` is required.

        To test without alerting, turn alerting off (``update_rule_deployment``) first.
        """
        return self._retrohunt_wf.run(rule=rule, hours=hours, start_time=start_time, end_time=end_time,
                                      confirm=confirm, wait_s=wait_s)

    @capability(
        capability_id="rule.retrohunt.get",
        name="Get Retrohunt",
        description="Gets a retrohunt's state (RUNNING, DONE, CANCELLED, FAILED), progress, windows and pinned rule version; when done, counts the version's detections in the window and those the retrohunt created.",
        category="rule",
        mcp_tool_name="get_retrohunt",
        composed=False,
        kind="query",
        cardinality="single",
        evidence_path="evidence/rule/retrohunt",
    )
    def get_retrohunt(self, rule: str, retrohunt: str) -> RetrohuntResult:
        """A retrohunt by rule and retrohunt (or operation) ID ``oh_<uuid>``."""
        return self._retrohunt_wf.get(rule, retrohunt)

    @capability(
        capability_id="rule.retrohunt.list",
        name="List Retrohunts",
        description="Lists a custom rule's retrohunts with state, progress, searched window, run time and rule version.",
        category="rule",
        mcp_tool_name="list_retrohunts",
        composed=False,
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/rule/retrohunts",
    )
    def list_retrohunts(self, rule: str, max_results: int = 50) -> List[Retrohunt]:
        """Retrohunts of one custom rule."""
        return self._retrohunt_wf.list(rule, max_results=max_results)

    @capability(
        capability_id="content_hub.rule.get",
        name="Get Content Hub Curated Rule",
        description="Gets a curated rule (ur_...) as Content Hub publishes it: title, rule set, precision, severity, MITRE tactics and techniques, update time, and its YARA-L when the logic is visible (about 98% of rules; the rest are ruleTextHidden).",
        category="rule",
        mcp_tool_name="get_content_hub_rule",
        composed=False,
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/rule/content_hub_rule",
    )
    def get_content_hub_rule(self, rule_id: str) -> ContentHubRule:
        """A Content Hub curated rule, with its logic when visible."""
        return self._curated_copy_wf.get_content_hub_rule(rule_id)

    @capability(
        capability_id="rule.curated_copy.prepare",
        name="Prepare Curated Rule Copy",
        description="Previews a custom-rule copy of a curated rule (no writes): renamed curated_copy_<name>, source recorded in meta, outcome section pruned to the 20-variable custom-rule limit (condition, risk score and suppression key always kept), compiled with rule.verify, and any existing copy found (outdated if Content Hub changed since). Curated rules cannot be retrohunted; copies can.",
        category="rule",
        mcp_tool_name="prepare_curated_rule_copy",
        composed=True,
        uses=("content_hub.rule.get", "rule.verify", "rule.list", "rule.get"),
        kind="workflow",
        evidence_path="evidence/rule/curated_copy_prepare",
    )
    def prepare_curated_rule_copy(self, rule_id: str, keep_outcomes: Optional[List[str]] = None) -> CuratedCopyPlan:
        """Copy preview; ``keep_outcomes`` names outcome variables to keep when pruning."""
        return self._curated_copy_wf.prepare(rule_id, keep_outcomes=keep_outcomes)

    @capability(
        capability_id="rule.curated_copy.create",
        name="Create Curated Rule Copy",
        description="Creates (or reuses) a custom-rule copy of a curated rule and keeps it disabled: not live and not alerting, so it uses no rule quota and its retrohunts raise no alerts. update=True refreshes a copy when Content Hub has a newer version. Refuses hidden logic, unprunable outcomes and copies that do not compile.",
        category="rule",
        mcp_tool_name="create_curated_rule_copy",
        composed=True,
        uses=("rule.curated_copy.prepare", "rule.create", "rule.patch", "rule.deployment.update"),
        side_effects=["create_rule", "write_rule", "write_rule_deployment"],
        kind="workflow",
        evidence_path="evidence/rule/curated_copy_create",
    )
    def create_curated_rule_copy(self, rule_id: str, keep_outcomes: Optional[List[str]] = None, update: bool = False,
                                 confirm: bool = False) -> CuratedCopy:
        """Creates or reuses the disabled copy. ``confirm=True`` is required."""
        return self._curated_copy_wf.create(rule_id, keep_outcomes=keep_outcomes, update=update, confirm=confirm)

    @capability(
        capability_id="rule.curated_copy.retrohunt",
        name="Retrohunt a Curated Rule via a Copy",
        description="Retrohunts a curated rule through its disabled custom-rule copy (created or reused): runs the copy over the last N hours or a start and end, lists the detections it found, and optionally attaches them to a SOAR case (attach_to_case, for example the case a threat hunt created). Refuses an alerting copy.",
        category="rule",
        mcp_tool_name="retrohunt_curated_rule",
        composed=True,
        uses=("rule.curated_copy.create", "rule.retrohunt.run", "rule.detections.list", "case.evidence.attach"),
        side_effects=["create_rule", "write_rule_deployment", "run_retrohunt", "attaches_case_evidence"],
        kind="workflow",
        evidence_path="evidence/rule/curated_copy_retrohunt",
    )
    def retrohunt_curated_rule(self, rule_id: str, hours: Optional[float] = None, start_time: Optional[datetime] = None,
                               end_time: Optional[datetime] = None, attach_to_case: Optional[str] = None,
                               keep_outcomes: Optional[List[str]] = None, wait_s: int = 300,
                               confirm: bool = False) -> CuratedCopyRetrohunt:
        """Copy, retrohunt, and optionally attach detections to ``attach_to_case``. ``confirm=True`` is required."""
        return self._curated_copy_wf.retrohunt(rule_id, hours=hours, start_time=start_time, end_time=end_time,
                                               attach_to_case=attach_to_case, keep_outcomes=keep_outcomes,
                                               wait_s=wait_s, confirm=confirm)

    @capability(
        capability_id="rule.case_environments",
        name="Rule to SOAR Environment Join",
        description="Counts distinct SOAR cases per (detection rule_id, case.environment) over a lookback window in one dashboard query.",
        category="rule",
        mcp_tool_name="get_rule_case_environments",
        composed=False,
        # Explicit: "case_environments" is not a known read verb. The
        # result is one aggregated dashboard query with a fixed row
        # limit, so it is bounded (same as rule.decay.telemetry).
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/rule/case_environments",
    )
    def get_rule_case_environments(self, lookback_days: int = 30) -> RuleCaseEnvironmentResult:
        """Rule -> SOAR environment join: distinct cases per (rule_id, environment).

        Pairs carry ``rule_id``, ``rule_name``, ``environment``, ``case_count``.
        One dashboard query (~15-20 s for 30 days). Raises on query error.
        """
        return self._rule_case_environments_wf.execute(lookback_days=lookback_days)

    # -------------------------------------------------------------------------
    # Custom YARA-L Detection Rules Facade Methods
    # -------------------------------------------------------------------------

    @capability(
        capability_id="rule.list",
        name="Search Detection Rules",
        description="Lists custom YARA-L detection rules in Chronicle SIEM.",
        category="rule",
        mcp_tool_name="list_rules",
        composed=False,
        evidence_path="evidence/rule/list",
    )
    def list_rules(
        self,
        page_size: int = 100,
        page_token: Optional[str] = None,
        filter_expr: Optional[str] = None,
        view: Optional[str] = None,
        all_pages: bool = False,
        max_results: Optional[int] = None,
    ) -> RuleListResult:
        """Lists custom YARA-L detection rules in Chronicle SIEM.

        One page by default (backward compatible). ``all_pages=True`` follows
        ``nextPageToken`` to the end; ``max_results`` caps the item count.
        """
        return self._list_rules_wf.execute(
            page_size=page_size,
            page_token=page_token,
            filter_expr=filter_expr,
            view=view,
            all_pages=all_pages,
            max_results=max_results,
        )

    @capability(
        capability_id="rule.get",
        name="Get Detection Rule",
        description="Retrieves full details and YARA-L logic of a detection rule.",
        category="rule",
        mcp_tool_name="get_rule",
        composed=False,
        evidence_path="evidence/rule/get",
    )
    def get_rule(
        self,
        rule_id_or_name: str,
        view: str = "FULL",
    ) -> RuleDetail:
        """Retrieves full details and YARA-L logic of a detection rule."""
        return self._get_rule_wf.execute(
            rule_id_or_name=rule_id_or_name,
            view=view,
        )

    @capability(
        capability_id="rule.verify",
        name="Verify Rule Text",
        description="Validates YARA-L 2.0 rule syntax against the Chronicle compiler.",
        category="rule",
        mcp_tool_name="verify_rule_text",
        composed=False,
        evidence_path="evidence/rule/verify",
    )
    def verify_rule(self, rule_text: str) -> RuleValidationResult:
        """Validates YARA-L 2.0 rule syntax against the Chronicle compiler."""
        return self._verify_rule_wf.execute(rule_text=rule_text)

    def validate_rule(self, rule_text: str) -> RuleValidationResult:
        """Alias for verify_rule: validates YARA-L 2.0 rule syntax."""
        return self.verify_rule(rule_text=rule_text)

    @capability(
        capability_id="rule.create",
        name="Create Detection Rule",
        description="Creates a new YARA-L detection rule in Chronicle SIEM.",
        category="rule",
        mcp_tool_name="create_rule",
        composed=False,
        side_effects=["create_rule"],
        evidence_path="evidence/rule/create",
    )
    def create_rule(self, rule_text: str) -> RuleDetail:
        """Creates a new YARA-L detection rule in Chronicle SIEM."""
        return self._create_rule_wf.execute(rule_text=rule_text)

    @capability(
        capability_id="rule.patch",
        name="Patch Detection Rule",
        description="Updates the YARA-L logic of an existing detection rule.",
        category="rule",
        mcp_tool_name="patch_rule",
        composed=False,
        side_effects=["write_rule"],
        evidence_path="evidence/rule/patch",
    )
    def patch_rule(
        self,
        rule_id_or_name: str,
        rule_text: str,
        update_mask: Optional[str] = None,
    ) -> RuleDetail:
        """Updates the YARA-L logic of an existing detection rule."""
        return self._patch_rule_wf.execute(
            rule_id_or_name=rule_id_or_name,
            rule_text=rule_text,
            update_mask=update_mask,
        )

    @capability(
        capability_id="rule.delete",
        name="Delete Detection Rule",
        description="Deletes a custom detection rule from Chronicle SIEM.",
        category="rule",
        mcp_tool_name="delete_rule",
        composed=False,
        side_effects=["delete_rule"],
        evidence_path="evidence/rule/delete",
    )
    def delete_rule(self, rule_id_or_name: str) -> Dict[str, Any]:
        """Deletes a custom detection rule from Chronicle SIEM."""
        return self._delete_rule_wf.execute(rule_id_or_name=rule_id_or_name)

    @capability(
        capability_id="rule.revisions",
        name="List Rule Revisions",
        description="Lists historical revisions and version history of a detection rule.",
        category="rule",
        mcp_tool_name="list_rule_revisions",
        composed=False,
        evidence_path="evidence/rule/revisions",
    )
    def list_rule_revisions(
        self,
        rule_id_or_name: str,
        page_size: int = 100,
        page_token: Optional[str] = None,
    ) -> RuleRevisionListResult:
        """Lists historical revisions and version history of a detection rule."""
        return self._list_rule_revisions_wf.execute(
            rule_id_or_name=rule_id_or_name,
            page_size=page_size,
            page_token=page_token,
        )

    @capability(
        capability_id="rule.deployment.list",
        name="List Rule Deployments",
        description="Lists deployment, frequency, and alerting status for all detection rules.",
        category="rule",
        mcp_tool_name="list_rule_deployments",
        composed=False,
        # Explicit: detection/config inventory sized by tenant configuration (not event volume)
        # and capped by max_results/page_size; agents audit it as a whole.
        cardinality="bounded",
        evidence_path="evidence/rule/deployment/list",
    )
    def list_rule_deployments(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
        all_pages: bool = False,
        max_results: Optional[int] = None,
    ) -> RuleDeploymentListResult:
        """Lists deployment, frequency, and alerting status for all detection rules.

        ``all_pages=True`` follows ``nextPageToken`` to the end.
        """
        return self._list_rule_deployments_wf.execute(
            page_size=page_size,
            page_token=page_token,
            all_pages=all_pages,
            max_results=max_results,
        )

    @capability(
        capability_id="rule.deployment.get",
        name="Get Rule Deployment",
        description="Retrieves deployment, frequency, and alerting status of a rule.",
        category="rule",
        mcp_tool_name="get_rule_deployment",
        composed=False,
        evidence_path="evidence/rule/deployment/get",
    )
    def get_rule_deployment(self, rule_id_or_name: str) -> RuleDeployment:
        """Retrieves deployment, frequency, and alerting status of a rule."""
        return self._get_rule_deployment_wf.execute(rule_id_or_name=rule_id_or_name)

    @capability(
        capability_id="rule.deployment.update",
        name="Update Rule Deployment",
        description="Updates deployment properties (enabled, alerting, frequency) of a rule.",
        category="rule",
        mcp_tool_name="update_rule_deployment",
        composed=False,
        side_effects=["write_rule_deployment"],
        evidence_path="evidence/rule/deployment/update",
    )
    def update_rule_deployment(
        self,
        rule_id_or_name: str,
        enabled: Optional[bool] = None,
        alerting: Optional[bool] = None,
        run_frequency: Optional[str] = None,
        update_mask: Optional[str] = None,
    ) -> RuleDeployment:
        """Updates deployment properties (enabled, alerting, frequency) of a rule."""
        return self._update_rule_deployment_wf.execute(
            rule_id_or_name=rule_id_or_name,
            enabled=parse_strict_bool(enabled, "enabled"),
            alerting=parse_strict_bool(alerting, "alerting"),
            run_frequency=run_frequency,
            update_mask=update_mask,
        )

    @capability(
        capability_id="rule.errors",
        name="List Rule Execution Errors",
        description="Lists runtime and execution errors across detection rules.",
        category="rule",
        mcp_tool_name="list_rule_errors",
        composed=False,
        evidence_path="evidence/rule/errors",
    )
    def list_rule_errors(
        self,
        rule_id_or_name: Optional[str] = None,
        page_size: int = 100,
        page_token: Optional[str] = None,
        all_pages: bool = False,
        max_results: Optional[int] = None,
        since: Optional[Any] = None,
    ) -> RuleExecutionErrorListResult:
        """Lists runtime and execution errors across detection rules.

        The API has no time filter. ``since`` (datetime or RFC3339) keeps
        errors whose ``timeRange.endTime`` is at or after it and implies
        ``all_pages=True``.
        """
        return self._list_rule_errors_wf.execute(
            rule_id_or_name=rule_id_or_name,
            page_size=page_size,
            page_token=page_token,
            all_pages=all_pages,
            max_results=max_results,
            since=since,
        )

    @capability(
        capability_id="rule.detections.list",
        name="List Rule Detections",
        description=(
            "Lists detection records of one custom rule (latest, a specific version or all versions) with "
            "time window, time basis and alert-state filters: detection fields, outcomes, risk score, MITRE "
            "labels and UI link. UDM event references are opt-in. Curated rules are not served."
        ),
        category="rule",
        mcp_tool_name="list_rule_detections",
        composed=False,
        # Explicit: scoped to one required rule_id and capped by max_results (default 100).
        cardinality="bounded",
        evidence_path="evidence/rule/detections",
    )
    def list_rule_detections(
        self,
        rule_id: str,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        list_basis: Optional[str] = None,
        alert_state: Optional[str] = None,
        include_events: bool = False,
        max_results: int = 100,
    ) -> RuleDetectionBatch:
        """Lists detection records of a custom rule (``legacy:legacySearchDetections``).

        Args:
            rule_id: ``ru_<uuid>`` (latest version), ``ru_<uuid>@v_<s>_<ns>`` (one version),
                ``ru_<uuid>@-`` (all versions), or a ``.../rules/...`` resource name.
                Curated ``ur_`` IDs raise ValueError (the endpoint rejects them).
            start_time / end_time: RFC 3339 window; ``list_basis`` defaults to
                ``DETECTION_TIME`` when either is set (or ``CREATED_TIME``).
            alert_state: ``ALERTING`` or ``NOT_ALERTING``.
            include_events: add ``collection_elements`` (UDM event references, ~8 KB
                per detection).
            max_results: cap on detections returned; ``truncated`` reports more exist.
        """
        return self._list_rule_detections_wf.execute(
            rule_id=rule_id,
            start_time=start_time,
            end_time=end_time,
            list_basis=list_basis,
            alert_state=alert_state,
            include_events=include_events,
            max_results=max_results,
        )

    @capability(
        capability_id="rule.audit_health",
        name="Audit Detection Rule Health",
        description="Audits and correlates Chronicle YARA-L rules, execution errors, latency observability, and detection decay.",
        category="rule",
        mcp_tool_name="audit_rule_health",
        composed=True,
        uses=(
            "rule.list",
            "rule.errors",
            "rule.deployment.list",
            "rule.decay.telemetry",
            "curated_detections.deployments.list",
            "dashboard.execute_query",
        ),
        evidence_path="evidence/rule/audit_health",
    )
    def audit_rule_health(
        self,
        include_curated: bool = True,
        latency_threshold_min: float = 30.0,
        page_size: int = 100,
        error_lookback_days: Optional[int] = None,
    ) -> RuleHealthReport:
        """Audits detection rule health, errors, latencies, and decay.

        Reads every page of rules, deployments and errors; curated rule sets
        are classified from their real deployments. Telemetry failures are
        reported in ``telemetry_errors`` / ``*_available``.
        ``error_lookback_days`` limits which execution errors count (None =
        full history, the previous behaviour).
        """
        return self._audit_rule_health_wf.execute(
            include_curated=include_curated,
            latency_threshold_min=latency_threshold_min,
            page_size=page_size,
            error_lookback_days=error_lookback_days,
        )

    @capability(
        capability_id="rule.decay.audit",
        name="Audit Detection Rule Decay",
        description="Audits detection rules for compilation breakage, silence, staleness, and unpopulated UDM fields with DPS scoring.",
        category="rule",
        mcp_tool_name="audit_rule_decay",
        composed=True,
        uses=(
            "rule.list",
            "rule.get",
            "rule.verify",
            "rule.deployment.list",
            "rule.decay.telemetry",
            "dashboard.execute_query",
        ),
        evidence_path="evidence/rule/decay_audit",
    )
    def audit_rule_decay(
        self,
        rule_id: Optional[str] = None,
        lookback_days: int = 90,
        check_population: bool = True,
        schema_cache: Optional[Any] = None,
        max_workers: int = 4,
    ) -> RuleDecayReport:
        """Audits detection rules for compilation breakage, silence, staleness, and unpopulated UDM fields with DPS scoring.

        Read-only when ``schema_cache`` is None. Telemetry and per-rule check
        failures are reported (``telemetry_available``, ``telemetry_errors``,
        ``check_errors``), never turned into SILENT / BROKEN_COMPILATION.
        """
        return self._audit_rule_decay_wf.execute(
            rule_id=rule_id,
            lookback_days=lookback_days,
            check_population=check_population,
            schema_cache=schema_cache,
            max_workers=max_workers,
        )

    @capability(
        capability_id="rule.decay.telemetry",
        name="Query Rule Detection Telemetry (90-Day)",
        description="Queries 90-day detection count aggregations using authoritative native detection schema.",
        category="rule",
        mcp_tool_name="get_rule_detection_counts",
        composed=False,
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/rule/decay_telemetry",
    )
    def get_rule_detection_counts(
        self,
        lookback_days: int = 90,
    ) -> Dict[str, Dict[str, Any]]:
        """Queries 90-day detection count aggregations using authoritative native detection schema.

        Raises on query failure (an empty dict means no rule fired).
        """
        return self._query_rule_detection_counts_wf.execute(lookback_days=lookback_days)

    @capability(
        capability_id="rule.detection_series",
        name="Query Bucketed Rule Detection Series",
        description="Per-rule detection counts bucketed by hour or day (UTC) over a lookback window, in one dashboard query.",
        category="rule",
        mcp_tool_name="get_rule_detection_series",
        composed=False,
        # Explicit: "detection_series" is not a known read verb. One
        # aggregated dashboard query with a fixed row limit -> bounded.
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/rule/detection_series",
    )
    def get_rule_detection_series(
        self,
        lookback_hours: int = 24,
        bucket: str = "hour",
        rule_ids: Optional[Union[List[str], str]] = None,
    ) -> RuleDetectionSeriesResult:
        """Per-rule detection counts bucketed by ``"hour"`` or ``"day"`` (UTC), oldest first.

        One dashboard query; raises on query error. Each series has
        ``rule_id``, ``rule_name`` and ``buckets`` of ``(bucket_start, count)``;
        empty buckets are omitted.
        """
        ids = parse_id_list(rule_ids, "rule_ids") if rule_ids else None
        return self._query_rule_detection_series_wf.execute(
            lookback_hours=lookback_hours,
            bucket=bucket,
            rule_ids=ids or None,
        )

    @capability(
        capability_id="rule.conflict.audit",
        name="Audit Detection Rule Conflicts & Overlaps",
        description="Performs semantic dual-rule YARA-L logic comparison, identifies REDUNDANCY, OVERLAP, CONTRADICTION, or SCOPE GAPS, and computes Conflict Overlap Score (COS: 0-100).",
        category="rule",
        mcp_tool_name="audit_rule_conflicts",
        composed=True,
        uses=("rule.get", "rule.deployment.list"),
        evidence_path="evidence/rule/conflict_audit",
    )
    def audit_rule_conflicts(
        self,
        rule_id: str,
        limit: int = 6,
    ) -> RuleConflictAuditResult:
        """Audits detection rule for semantic overlaps, contradictions, redundancies, and computes COS."""
        return self._audit_rule_conflict_wf.execute(rule_id=rule_id, limit=limit)

    @capability(
        capability_id="rule.conflict.batch_audit",
        name="Batch Audit Rule Conflicts & Overlaps",
        description="Discovers and ranks semantic rule conflicts across tenant active rules with batch chunking and Evidence Fabric persistence.",
        category="rule",
        mcp_tool_name="batch_audit_rule_conflicts",
        composed=True,
        uses=("rule.list", "rule.deployment.list", "rule.conflict.audit"),
        evidence_path="evidence/rule/conflict_batch_audit",
    )
    def batch_audit_rule_conflicts(
        self,
        limit: int = 50,
        batch_size: int = 10,
        min_cos: float = 45.0,
    ) -> BatchRuleConflictAuditResult:
        """Discovers and scores rule conflicts and overlaps across all tenant active rules."""
        return self._batch_audit_rule_conflicts_wf.execute(limit=limit, batch_size=batch_size, min_cos=min_cos)

    @capability(
        capability_id="detection.tdo.generate",
        name="Generate Threat Detection Opportunities",
        description="Turns curated threat text into Threat Detection Opportunities (MITRE mapping, procedures, observables, log types), flagging log types the tenant has not ingested recently. Generation only; refuses oversized input by default.",
        category="rule",
        mcp_tool_name="generate_threat_detection_opportunity",
        composed=False,
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/rule/de_tdo",
    )
    def generate_threat_detection_opportunities(self, threat: str, max_chars: int = DEFAULT_MAX_THREAT_CHARS,
                                                check_ingestion: bool = True,
                                                ingestion_lookback_days: int = 7) -> TdoGenerateResult:
        """Stage 1: threat text -> TDOs (``:generateThreatDetectionOpportunity``).

        Output quality follows input quality: describe concrete attacker behaviour.
        Input longer than ``max_chars`` is refused (raise it deliberately); large
        inputs produce many TDOs, and each later stage runs per TDO for minutes.
        Live, a two-sentence threat gave 3 TDOs in about 20 s. With
        ``check_ingestion`` each TDO's ``log_type_ingestion`` shows which of its log
        types had ingestion in the last ``ingestion_lookback_days`` (product source
        statistics), so TDOs for telemetry you do not collect stand out. TDOs are LLM
        output: review them before the next stage.
        """
        return self._generate_tdo_wf.execute(threat=threat, max_chars=max_chars, check_ingestion=check_ingestion,
                                             ingestion_lookback_days=ingestion_lookback_days)

    @capability(
        capability_id="detection.synthetic_events.generate",
        name="Generate Synthetic Events for a TDO",
        description="Generates synthetic raw logs and UDM events that simulate one Threat Detection Opportunity. Generation only; nothing is ingested.",
        category="rule",
        mcp_tool_name="generate_synthetic_events",
        composed=False,
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/rule/de_synthetic_events",
    )
    def generate_synthetic_events(self, tdo: Union[ThreatDetectionOpportunity, Dict[str, Any]]) -> SyntheticEventsResult:
        """Stage 2: one TDO -> synthetic events (``:generateSyntheticEvents``).

        Pass the TDO unchanged (a ``ThreatDetectionOpportunity`` or its ``raw`` dict);
        it must have log types. Each event keeps the exact ``udm_json`` used for
        coverage evaluation, plus the UDM object and the decoded raw log. Live: 10
        events in about 135 s.
        """
        return self._generate_synthetic_events_wf.execute(tdo=tdo)

    @capability(
        capability_id="detection.coverage.evaluate",
        name="Evaluate Rule Coverage for Synthetic Events",
        description="Evaluates which tenant rules match one TDO's synthetic events (long-running; polls to completion). Ingests the events into the tenant for evaluation.",
        category="rule",
        mcp_tool_name="evaluate_rule_coverage_long_running",
        composed=False,
        side_effects=["ingest_synthetic_events"],
        evidence_path="evidence/rule/de_coverage",
    )
    def evaluate_rule_coverage(self, tdo_id: str, events: List[Union[SyntheticEvent, str]], confirm: bool = False,
                               exclude_composite: bool = False, wait: bool = True,
                               timeout_s: float = 3600.0) -> RuleCoverageResult:
        """Stage 3: synthetic events -> matching rules (``:evaluateRuleCoverageLongRunning``).

        ``events`` are ``SyntheticEvent`` objects or their UDM JSON strings. Starts a
        long-running operation and, with ``wait``, polls every 60 s until done or
        ``timeout_s``; ``covered`` is True when any rule matched, and matches carry the
        rule name where it can be looked up. Without ``wait``, check later with
        ``get_rule_coverage``. The synchronous variant is deprecated by the platform.
        ``confirm=True`` is required: the events are ingested into the tenant (labelled
        with a simulation ID) and evaluated by rules, so they can create detections,
        alerts and cases.
        """
        return self._evaluate_rule_coverage_wf.execute(tdo_id=tdo_id, events=events, confirm=confirm,
                                                       exclude_composite=exclude_composite, wait=wait,
                                                       timeout_s=timeout_s)

    @capability(
        capability_id="detection.coverage.get",
        name="Get Rule Coverage Result",
        description="Reads a rule coverage evaluation operation and returns its matches when done.",
        category="rule",
        mcp_tool_name="get_rule_coverage",
        composed=False,
        kind="query",
        cardinality="single",
        evidence_path="evidence/rule/de_coverage_get",
    )
    def get_rule_coverage(self, operation: str, tdo_id: str = "") -> RuleCoverageResult:
        """Reads a coverage operation started with ``evaluate_rule_coverage(wait=False)``."""
        return self._evaluate_rule_coverage_wf.check(operation=operation, tdo_id=tdo_id)

    @capability(
        capability_id="detection.rules.generate",
        name="Generate Rule Drafts for a TDO",
        description="Generates YARA-L rule drafts for one Threat Detection Opportunity and compiles each with rule verification. Nothing is created in the tenant.",
        category="rule",
        mcp_tool_name="generate_rules",
        composed=False,
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/rule/de_rules",
    )
    def generate_rule_drafts(self, tdo: Union[ThreatDetectionOpportunity, Dict[str, Any]],
                             verify: bool = True) -> RuleGenerateResult:
        """Stage 4: one TDO -> YARA-L drafts (``:generateRules``).

        The API returns only rule text; name, description, severity, tactic and
        technique come from the rule's ``meta`` block. With ``verify`` each draft is
        compiled (``verify_rule``). Drafts are not created; review them and use
        ``create_rule`` to deploy. Live: about 90 s.
        """
        return self._generate_rules_wf.execute(tdo=tdo, verify=verify)

    @capability(
        capability_id="rule.similarity.search",
        name="Search Similar Detection Rules",
        description="Finds semantically similar detection rules using 768-d text-embedding-004 vectors and cosine similarity.",
        category="rule",
        mcp_tool_name="find_similar_rules",
        composed=False,
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/rule/similarity_search",
    )
    def find_similar_rules(
        self,
        rule_id: str,
        limit: int = 6,
        auto_embed: bool = True,
        persist: bool = True,
    ) -> List[Dict[str, Any]]:
        """Finds candidate overlapping or conflicting rules via vector similarity search.

        On a cache miss the target rule is embedded (``auto_embed``) and, if
        ``persist``, the embedding is saved. ``persist=False`` searches with
        the fresh embedding without writing; ``auto_embed=False`` only reads
        the existing vector store.
        """
        return self._find_similar_rules_wf.execute(
            rule_id=rule_id, limit=limit, auto_embed=auto_embed, persist=persist
        )

    @capability(
        capability_id="rule.embeddings.sync",
        name="Synchronize Rule Embeddings",
        description="Batch computes and stores text-embedding-004 vector embeddings for all active tenant rules.",
        category="rule",
        mcp_tool_name="sync_rule_embeddings",
        composed=False,
        kind="primitive",
        side_effects=["write_embedding_cache"],
        evidence_path="evidence/rule/embeddings_sync",
    )
    def sync_rule_embeddings(
        self,
        batch_size: int = 50,
        force_refresh: bool = False,
        include_curated: bool = True,
    ) -> Dict[str, Any]:
        """Synchronizes vector embeddings for all active tenant detection rules in batches."""
        return self._sync_rule_embeddings_wf.execute(
            batch_size=batch_size,
            force_refresh=force_refresh,
            include_curated=include_curated,
        )

    @capability(
        capability_id="rule.audit",
        name="Unified Detection Rule Repository Audit",
        description="Performs an end-to-end repository audit across custom and curated rules, synchronizing vector embeddings, calculating DPS decay, discovering cross-rule conflicts, and updating Firestore Evidence Fabric.",
        category="rule",
        mcp_tool_name="audit_rules",
        composed=True,
        uses=(
            "rule.list",
            "rule.deployment.list",
            "rule.errors",
            "rule.embeddings.sync",
            "rule.decay.audit",
            "rule.conflict.batch_audit",
        ),
        evidence_path="evidence/rule/audit",
    )
    def audit_rules(
        self,
        include_curated: bool = True,
        sync_embeddings: bool = True,
        lookback_days: int = 90,
        run_conflict_scan: bool = True,
        batch_size: int = 50,
        page_size: int = 1000,
    ) -> RuleAuditReport:
        """Executes full detection rule repository audit across custom and curated rules."""
        return self._audit_rules_wf.execute(
            include_curated=include_curated,
            sync_embeddings=sync_embeddings,
            lookback_days=lookback_days,
            run_conflict_scan=run_conflict_scan,
            batch_size=batch_size,
            page_size=page_size,
        )
