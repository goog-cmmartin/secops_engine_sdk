"""Engine mixin: Curated detections, findings refinements, tuning, content packs."""

from typing import Any, Dict, List, Optional, Union


from secops_engine_sdk.engine.domain import (
    ContentPackBatch,
    ContentPackDetail,
    ContentPackSearchQuery,
    CuratedDetectionHealthReport,
    CuratedDetectionMetrics,
    CuratedRuleDetail,
    CuratedRuleSearchQuery,
    CuratedRuleSetBatch,
    CuratedRuleSetDeployment,
    CuratedRuleSetDetail,
    DetectionTuningReport,
    CorrelatedSamplingBatch,
    DetectionTuningProposal,
    EntityCardinalityReport,
    FindingsRefinementBatch,
    FindingsRefinementSummary,
    FindingsRefinementTestResult,
    NoisyRulesBatch,
    RuleCaseHistoryBatch,
)
from secops_engine_sdk.engine.parsing import parse_id_list
from secops_engine_sdk.engine.workflows.content_pack import (
    GetContentPackDetailWorkflow,
    ListContentPackCategoriesWorkflow,
    SearchContentPacksWorkflow,
)
from secops_engine_sdk.engine.workflows.curated_detections import (
    GetCuratedDetectionMetricsWorkflow,
    GetCuratedRuleDetailWorkflow,
    GetCuratedRuleSetDetailWorkflow,
    ListCuratedRuleSetDeploymentsWorkflow,
    ListCuratedRuleSetsWorkflow,
    ListCuratedRulesWorkflow,
    SearchCuratedRuleSetsWorkflow,
    SetCuratedRuleSetDeploymentWorkflow,
)
from secops_engine_sdk.engine.workflows.detection_tuning import (
    AnalyzeEntityCardinalityWorkflow,
    CrossReferenceRuleCasesWorkflow,
    DiagnoseAndTuneDetectionWorkflow,
    FindTopNoisyRulesWorkflow,
    ManageFindingsRefinementsWorkflow,
    SampleDetectionEventsWorkflow,
    SynthesizeMultiFactorExclusionWorkflow,
    SynthesizeTuningProposalWorkflow,
    TestFindingsRefinementWorkflow,
)
from secops_engine_sdk.engine.domain import (
    CuratedRuleListResult,
    CuratedRuleSetDeploymentListResult,
    CuratedRuleSetListResult,
)
from secops_engine_sdk.engine.facade._base import capability


class CuratedDetectionsMixin:
    """Curated detections, findings refinements, tuning, content packs."""

    _WORKFLOWS = {
        "_search_content_packs_wf": lambda e: SearchContentPacksWorkflow(e.adapter),
        "_get_content_pack_wf": lambda e: GetContentPackDetailWorkflow(e.adapter),
        "_list_content_pack_cats_wf": lambda e: ListContentPackCategoriesWorkflow(e.adapter),
        "_search_curated_rulesets_wf": lambda e: SearchCuratedRuleSetsWorkflow(e.adapter),
        "_list_curated_rule_set_deployments_wf": lambda e: ListCuratedRuleSetDeploymentsWorkflow(e.adapter),
        "_list_curated_rulesets_wf": lambda e: ListCuratedRuleSetsWorkflow(e.adapter),
        "_list_curated_rules_wf": lambda e: ListCuratedRulesWorkflow(e.adapter),
        "_get_curated_ruleset_wf": lambda e: GetCuratedRuleSetDetailWorkflow(e.adapter),
        "_get_curated_rule_wf": lambda e: GetCuratedRuleDetailWorkflow(e.adapter),
        "_get_curated_metrics_wf": lambda e: GetCuratedDetectionMetricsWorkflow(e.adapter),
        "_set_curated_ruleset_deployment_wf": lambda e: SetCuratedRuleSetDeploymentWorkflow(e.adapter),
        "_find_top_noisy_rules_wf": lambda e: FindTopNoisyRulesWorkflow(e.adapter),
        "_analyze_entity_cardinality_wf": lambda e: AnalyzeEntityCardinalityWorkflow(e.adapter),
        "_cross_reference_rule_cases_wf": lambda e: CrossReferenceRuleCasesWorkflow(e.adapter),
        "_test_findings_refinement_wf": lambda e: TestFindingsRefinementWorkflow(e.adapter),
        "_manage_findings_refinements_wf": lambda e: ManageFindingsRefinementsWorkflow(e.adapter),
        "_diagnose_and_tune_detection_wf": lambda e: DiagnoseAndTuneDetectionWorkflow(
            e.adapter,
            e._analyze_entity_cardinality_wf,
            e._cross_reference_rule_cases_wf,
            e._test_findings_refinement_wf,
        ),
        "_sample_detection_events_wf": lambda e: SampleDetectionEventsWorkflow(e.adapter),
        "_synthesize_multi_factor_exclusion_wf": lambda e: SynthesizeMultiFactorExclusionWorkflow(),
        "_synthesize_tuning_proposal_wf": lambda e: SynthesizeTuningProposalWorkflow(
            e.adapter,
            e._find_top_noisy_rules_wf,
            e._analyze_entity_cardinality_wf,
            e._sample_detection_events_wf,
            e._synthesize_multi_factor_exclusion_wf,
            e._test_findings_refinement_wf,
        ),
    }

    @capability(
        capability_id="content_pack.search",
        name="Content Hub Content Packs Discovery",
        description="Searches, lists, and filters Content Hub Marketplace Content Packs across categories and pack types.",
        category="content_pack",
        mcp_tool_name="search_content_packs",
        composed=False,
        evidence_path="evidence/content_pack/search",
    )
    def search_content_packs(
        self,
        query: Optional[str] = None,
        category: Optional[str] = None,
        pack_type: Optional[str] = None,
        deployed: Optional[bool] = None,
        limit: int = 100,
    ) -> ContentPackBatch:
        """Searches and filters Content Hub Marketplace Content Packs."""
        q = ContentPackSearchQuery(
            query=query,
            category=category,
            pack_type=pack_type,
            deployed=deployed,
            limit=limit,
        )
        return self._search_content_packs_wf.execute(q)

    @capability(
        capability_id="content_pack.get",
        name="Content Hub Content Pack Deep Inspection",
        description="Retrieves complete Content Pack details and bundled playbooks, integrations, dashboards, rulesets, and queries.",
        category="content_pack",
        mcp_tool_name="get_content_pack",
        composed=False,
        evidence_path="evidence/content_pack/get",
    )
    def get_content_pack(
        self,
        pack_id_or_title: str,
    ) -> ContentPackDetail:
        """Retrieves a complete Content Pack composite with bundled components."""
        return self._get_content_pack_wf.execute(pack_id_or_title)

    @capability(
        capability_id="content_pack.categories",
        name="Content Hub Categories Taxonomy",
        description="Discovers and aggregates the taxonomy of Content Hub categories with pack counts.",
        category="content_pack",
        mcp_tool_name="list_content_pack_categories",
        composed=False,
        # Explicit: tenant configuration catalog (sized by tenant config, not event volume);
        # agents need the full list, so it is bounded rather than filter-gated.
        cardinality="bounded",
        evidence_path="evidence/content_pack/categories",
    )
    def list_content_pack_categories(self) -> List[Dict[str, Any]]:
        """Discovers and aggregates distinct Content Hub categories with pack counts."""
        return self._list_content_pack_cats_wf.execute()

    @capability(
        capability_id="curated_detections.search_rulesets",
        name="Search Curated Rule Sets",
        description="Discovers and searches Google SecOps Curated Rule Sets with MITRE ATT&CK mappings and log sources.",
        category="curated_detections",
        mcp_tool_name="search_curated_rulesets",
        composed=False,
        evidence_path="evidence/curated_detections/rulesets",
    )
    def search_curated_rulesets(
        self,
        query: Optional[str] = None,
        category: Optional[str] = None,
        mitre_tactic: Optional[str] = None,
        mitre_technique: Optional[str] = None,
        log_source: Optional[str] = None,
        limit: int = 50,
    ) -> CuratedRuleSetBatch:
        """Discovers and searches Google SecOps Curated Rule Sets."""
        q = CuratedRuleSearchQuery(
            query=query,
            category=category,
            mitre_tactic=mitre_tactic,
            mitre_technique=mitre_technique,
            log_source=log_source,
            limit=limit,
        )
        return self._search_curated_rulesets_wf.execute(q)

    @capability(
        capability_id="curated_detections.deployments.list",
        name="List Curated Rule Set Deployments",
        description="Lists every curated rule set BROAD/PRECISE deployment (enabled, alerting) in one bulk call, optionally joined with rule set display names.",
        category="curated_detections",
        mcp_tool_name="list_curated_rule_set_deployments",
        composed=False,
        # Explicit: detection/config inventory sized by tenant configuration (not event volume)
        # and capped by max_results/page_size; agents audit it as a whole.
        cardinality="bounded",
        evidence_path="evidence/curated_detections/deployments_list",
    )
    def list_curated_rule_set_deployments(
        self,
        include_display_names: bool = True,
        page_size: int = 1000,
        max_results: Optional[int] = None,
    ) -> CuratedRuleSetDeploymentListResult:
        """Lists every curated rule set precision deployment (all pages, one bulk endpoint).

        Records: ``rule_set_id``, ``category_id``, ``precision`` (BROAD/PRECISE),
        ``enabled``, ``alerting``, ``display_name`` (joined from the rule set
        catalog when ``include_display_names``), ``resource_name``, ``raw``.
        """
        return self._list_curated_rule_set_deployments_wf.execute(
            include_display_names=include_display_names,
            page_size=page_size,
            max_results=max_results,
        )

    @capability(
        capability_id="curated_detections.rulesets.list",
        name="List Curated Rule Sets",
        description="Lists Curated Rule Sets with page-token pagination (all_pages / max_results).",
        category="curated_detections",
        mcp_tool_name="list_curated_rulesets",
        composed=False,
        evidence_path="evidence/curated_detections/rulesets_list",
    )
    def list_curated_rulesets(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
        all_pages: bool = False,
        max_results: Optional[int] = None,
        category_id: Optional[str] = None,
    ) -> CuratedRuleSetListResult:
        """Lists Curated Rule Sets (single page by default; ``all_pages=True`` for every page)."""
        return self._list_curated_rulesets_wf.execute(
            page_size=page_size,
            page_token=page_token,
            all_pages=all_pages,
            max_results=max_results,
            category_id=category_id,
        )

    @capability(
        capability_id="curated_detections.rules.list",
        name="List Curated Rules",
        description="Lists individual Google-curated rules with page-token pagination (slow endpoint; cache results).",
        category="curated_detections",
        mcp_tool_name="list_curated_rules",
        composed=False,
        # Explicit: detection/config inventory sized by tenant configuration (not event volume)
        # and capped by max_results/page_size; agents audit it as a whole.
        cardinality="bounded",
        evidence_path="evidence/curated_detections/rules_list",
    )
    def list_curated_rules(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
        all_pages: bool = False,
        max_results: Optional[int] = None,
    ) -> CuratedRuleListResult:
        """Lists individual curated rules (single page by default; slow, ~20 s per page)."""
        return self._list_curated_rules_wf.execute(
            page_size=page_size,
            page_token=page_token,
            all_pages=all_pages,
            max_results=max_results,
        )

    @capability(
        capability_id="curated_detections.get_ruleset",
        name="Curated Rule Set Deep Inspection",
        description="Deep-inspects a Curated Rule Set, its broad/precise deployments, member rules, and detection telemetry.",
        category="curated_detections",
        mcp_tool_name="get_curated_ruleset",
        composed=False,
        evidence_path="evidence/curated_detections/ruleset_get",
    )
    def get_curated_ruleset(
        self,
        ruleset_id_or_title: str,
        include_rules: bool = True,
        include_detection_count: bool = True,
    ) -> CuratedRuleSetDetail:
        """Deep-inspects a Curated Rule Set, its deployments, member rules, and detection telemetry.

        IDs and resource names are fetched directly; titles must match exactly
        or be a unique substring (ambiguity raises). ``include_rules=False``
        skips the slow member-rule catalog scan.
        """
        return self._get_curated_ruleset_wf.execute(
            ruleset_id_or_title,
            include_rules=include_rules,
            include_detection_count=include_detection_count,
        )

    @capability(
        capability_id="curated_detections.get_rule",
        name="Curated Rule YARA-L Inspection",
        description="Retrieves an individual Curated Rule, its MITRE techniques, false positives, and raw YARA-L logic.",
        category="curated_detections",
        mcp_tool_name="get_curated_rule",
        composed=False,
        evidence_path="evidence/curated_detections/rule_get",
    )
    def get_curated_rule(
        self,
        rule_id_or_title: str,
    ) -> CuratedRuleDetail:
        """Retrieves a Curated Rule, its metadata, and its executable YARA-L logic."""
        return self._get_curated_rule_wf.execute(rule_id_or_title)

    @capability(
        capability_id="curated_detections.metrics",
        name="Curated Detection Metrics & Quotas",
        description="Aggregates detection firing counts and retrieves tenant-wide rule quotas and telemetry.",
        category="curated_detections",
        mcp_tool_name="get_curated_detection_metrics",
        composed=False,
        evidence_path="evidence/curated_detections/metrics",
    )
    def get_curated_detection_metrics(
        self,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
    ) -> CuratedDetectionMetrics:
        """Aggregates detection firing counts and retrieves tenant rule engine quotas."""
        return self._get_curated_metrics_wf.execute(start_time=start_time, end_time=end_time)

    @capability(
        capability_id="curated_detections.set_deployment",
        name="Set Curated Rule Set Deployment",
        description="Updates enabled and alerting states for a Curated Rule Set precision deployment.",
        category="curated_detections",
        mcp_tool_name="set_curated_ruleset_deployment",
        composed=False,
        side_effects=["write_curated_deployment"],
        evidence_path="evidence/curated_detections/deployment_set",
    )
    def set_curated_ruleset_deployment(
        self,
        ruleset_id_or_title: str,
        precision: str = "PRECISE",
        enabled: Optional[bool] = None,
        alerting: Optional[bool] = None,
        sync_rules: bool = True,
    ) -> CuratedRuleSetDeployment:
        """Updates enabled and alerting states for a Curated Rule Set precision deployment."""
        return self._set_curated_ruleset_deployment_wf.execute(
            ruleset_id_or_title=ruleset_id_or_title,
            precision=precision,
            enabled=enabled,
            alerting=alerting,
            sync_rules=sync_rules,
        )

    @capability(
        capability_id="curated_detections.audit_health",
        name="Curated Detections Health & Hygiene Audit",
        description="Performs a comprehensive deployment posture audit, detects misconfigurations like broad alerting, identifies top firing rules, and ranks newest/oldest content.",
        category="curated_detections",
        mcp_tool_name="audit_curated_detections_health",
        composed=True,
        uses=(
            "curated_detections.search_rulesets",
            "curated_detections.get_ruleset",
            "curated_detections.metrics",
        ),
        evidence_path="evidence/curated_detections/audit_health",
    )
    def audit_curated_detections_health(
        self,
        days: int = 7,
        scan_deployments: bool = True,
    ) -> CuratedDetectionHealthReport:
        """Performs a comprehensive health check and misconfiguration audit across Curated Detections."""
        from secops_engine_sdk.engine.workflows.curated_detections_health import generate_curated_detections_health_report

        return generate_curated_detections_health_report(
            engine=self,
            days=days,
            scan_deployments=scan_deployments,
        )

    # --- Detection Tuning & UDM Findings Refinements Methods ---

    @capability(
        capability_id="curated_detections.refinements.list",
        name="List UDM Findings Refinements",
        description="Lists active UDM findings refinements and detection exclusions across the tenant.",
        category="curated_detections",
        mcp_tool_name="list_findings_refinements",
        composed=False,
        # Explicit: detection/config inventory sized by tenant configuration (not event volume)
        # and capped by max_results/page_size; agents audit it as a whole.
        cardinality="bounded",
        evidence_path="evidence/curated_detections/refinements_list",
    )
    def list_findings_refinements(
        self,
        page_size: int = 100,
        page_token: Optional[str] = None,
        all_pages: bool = False,
        max_results: Optional[int] = None,
    ) -> FindingsRefinementBatch:
        """Lists active tenant UDM findings refinements and detection exclusions."""
        return self._manage_findings_refinements_wf.list_refinements(
            page_size=page_size,
            page_token=page_token,
            all_pages=all_pages,
            max_results=max_results,
        )

    @capability(
        capability_id="curated_detections.refinements.create",
        name="Create UDM Findings Refinement",
        description="Creates a new UDM findings refinement exclusion for curated rules or tenant-wide detections.",
        category="curated_detections",
        mcp_tool_name="create_findings_refinement",
        composed=False,
        side_effects=["create_findings_refinement"],
        evidence_path="evidence/curated_detections/refinements_create",
    )
    def create_findings_refinement(
        self,
        display_name: str,
        query: str,
        curated_rule_ids: Optional[Union[List[str], str]] = None,
    ) -> FindingsRefinementSummary:
        """Creates a new UDM findings refinement exclusion for curated rules or tenant-wide detections."""
        return self._manage_findings_refinements_wf.create_refinement(
            display_name=display_name,
            query=query,
            curated_rule_ids=parse_id_list(curated_rule_ids, "curated_rule_ids") or None,
        )

    @capability(
        capability_id="curated_detections.refinements.delete",
        name="Delete UDM Findings Refinement",
        description="Removes an active UDM findings refinement exclusion.",
        category="curated_detections",
        mcp_tool_name="delete_findings_refinement",
        composed=False,
        side_effects=["delete_findings_refinement"],
        evidence_path="evidence/curated_detections/refinements_delete",
    )
    def delete_findings_refinement(
        self,
        refinement_id: str,
    ) -> Dict[str, Any]:
        """Removes an active UDM findings refinement exclusion."""
        return self._manage_findings_refinements_wf.delete_refinement(refinement_id)

    @capability(
        capability_id="curated_detections.refinements.test",
        name="Test UDM Findings Refinement",
        description="Simulates and dry-runs an exclusion query against historical detections to compute noise suppression ratio.",
        category="curated_detections",
        mcp_tool_name="test_findings_refinement",
        composed=False,
        # Explicit: dry-run simulation against caller-supplied rule IDs and query; no state change.
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/curated_detections/refinements_test",
    )
    def test_findings_refinement(
        self,
        curated_rule_ids: Union[List[str], str],
        query: str,
        lookback_days: int = 14,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
    ) -> FindingsRefinementTestResult:
        """Simulates and dry-runs an exclusion query against historical detections to compute noise suppression ratio."""
        return self._test_findings_refinement_wf.execute(
            curated_rule_ids=parse_id_list(curated_rule_ids, "curated_rule_ids"),
            query=query,
            lookback_days=lookback_days,
            start_time=start_time,
            end_time=end_time,
        )

    @capability(
        capability_id="curated_detections.tuning.top_noisy_rules",
        name="Identify Top Noisy Rules",
        description="Aggregates and ranks top firing detection rules with alert state, volume, and Google vs Customer rule classification.",
        category="curated_detections",
        mcp_tool_name="find_top_noisy_rules",
        composed=False,
        # Explicit: aggregated ranking query bounded by top_n and lookback_days.
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/curated_detections/tuning_top_noisy",
    )
    def find_top_noisy_rules(
        self,
        lookback_days: int = 7,
        alert_state: str = "ALL",
        limit: int = 20,
    ) -> NoisyRulesBatch:
        """Aggregates and ranks top firing detection rules with alert state, volume, and Google vs Customer rule classification."""
        return self._find_top_noisy_rules_wf.execute(
            lookback_days=lookback_days,
            alert_state=alert_state,
            limit=limit,
        )

    @capability(
        capability_id="curated_detections.tuning.entity_cardinality",
        name="Analyze Entity Cardinality",
        description="Profiles multi-dimensional entity subfield distributions (IPs, hostnames, users, processes, DNS) for a detection rule.",
        category="curated_detections",
        mcp_tool_name="analyze_entity_cardinality",
        composed=False,
        # Explicit: read-only subfield cardinality aggregation bounded by required rule_id.
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/curated_detections/tuning_entity_cardinality",
    )
    def analyze_entity_cardinality(
        self,
        rule_id: str,
        dimensions: Optional[Union[List[str], str]] = None,
        lookback_days: int = 14,
        limit_per_dimension: int = 10,
    ) -> EntityCardinalityReport:
        """Profiles multi-dimensional entity subfield distributions (IPs, hostnames, users, processes, DNS) for a detection rule."""
        norm_dims = [dimensions] if isinstance(dimensions, str) else dimensions
        return self._analyze_entity_cardinality_wf.execute(
            rule_id=rule_id,
            dimensions=norm_dims,
            lookback_days=lookback_days,
            limit_per_dimension=limit_per_dimension,
        )

    @capability(
        capability_id="curated_detections.tuning.case_history",
        name="Cross-Reference Rule Cases",
        description="Cross-references historical SOAR cases associated with a detection rule to extract analyst resolutions and root causes.",
        category="curated_detections",
        mcp_tool_name="cross_reference_rule_cases",
        composed=False,
        # Explicit: read-only case history lookup bounded by required rule_id.
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/curated_detections/tuning_case_history",
    )
    def cross_reference_rule_cases(
        self,
        rule_id: str,
        lookback_days: int = 90,
        limit: int = 20,
        environment: Optional[str] = None,
    ) -> RuleCaseHistoryBatch:
        """Cross-references historical SOAR cases associated with a detection rule to extract analyst resolutions and root causes.

        Records include ``environment`` and the numeric ``soar_case_id``;
        ``environment`` filters by exact SOAR environment name.
        """
        return self._cross_reference_rule_cases_wf.execute(
            rule_id=rule_id,
            lookback_days=lookback_days,
            limit=limit,
            environment=environment,
        )

    @capability(
        capability_id="curated_detections.tuning.diagnose",
        name="Diagnose and Tune Detection",
        description="End-to-end autonomous workflow that analyzes noisy rules, profiles cardinality, cross-references SOAR cases, formulates exclusions, and dry-run tests suppression.",
        category="curated_detections",
        mcp_tool_name="tune_detection",
        composed=True,
        uses=(
            "curated_detections.tuning.entity_cardinality",
            "curated_detections.tuning.case_history",
            "curated_detections.refinements.test",
            "curated_detections.get_rule",
            "rule.get",
        ),
        evidence_path="evidence/curated_detections/tuning_diagnose",
    )
    def tune_detection(
        self,
        rule_id: str,
        lookback_days: int = 7,
    ) -> DetectionTuningReport:
        """End-to-end autonomous workflow that analyzes noisy rules, profiles cardinality, cross-references SOAR cases, formulates exclusions, and dry-run tests suppression."""
        return self._diagnose_and_tune_detection_wf.execute(
            rule_id=rule_id,
            lookback_days=lookback_days,
        )

    @capability(
        capability_id="curated_detections.tuning.samples",
        name="Sample Correlated Detection Events",
        description="Pulls correlated multi-attribute detection tuples (user + command + host + IP) from detection collection elements.",
        category="curated_detections",
        mcp_tool_name="sample_detection_events",
        composed=False,
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/curated_detections/tuning_samples",
    )
    def sample_detection_events(
        self,
        rule_id: str,
        lookback_days: int = 14,
        limit: int = 20,
    ) -> CorrelatedSamplingBatch:
        """Pulls correlated multi-attribute detection tuples (user + command + host + IP) from detection collection elements."""
        return self._sample_detection_events_wf.execute(
            rule_id=rule_id,
            lookback_days=lookback_days,
            limit=limit,
        )

    @capability(
        capability_id="curated_detections.tuning.synthesize",
        name="Synthesize Detection Tuning",
        description="Synthesizes safe multi-factor exclusions enforcing HITL safety guardrails, compiles candidate rule patches or UDM refinements, and calculates noise reduction projections.",
        category="curated_detections",
        mcp_tool_name="synthesize_detection_tuning",
        composed=True,
        uses=[
            "curated_detections.tuning.entity_cardinality",
            "curated_detections.tuning.samples",
            "curated_detections.refinements.test",
            "curated_detections.get_rule",
            "rule.get",
            "rule.verify",
        ],
        evidence_path="evidence/curated_detections/tuning_synthesize",
    )
    def synthesize_detection_tuning(
        self,
        rule_id: str,
        lookback_days: int = 14,
        dominance_threshold: float = 0.20,
    ) -> DetectionTuningProposal:
        """Synthesizes safe multi-factor exclusions enforcing HITL safety guardrails, compiles candidate rule patches or UDM refinements, and calculates noise reduction projections."""
        return self._synthesize_tuning_proposal_wf.execute(
            rule_id=rule_id,
            lookback_days=lookback_days,
            dominance_threshold=dominance_threshold,
        )
