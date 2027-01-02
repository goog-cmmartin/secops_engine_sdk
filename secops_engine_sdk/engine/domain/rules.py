"""Detection rules, health, decay, conflicts, audits, MITRE coverage."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

from typing import Any, Dict, List, Optional
from secops_engine_sdk.engine.domain.common import (
    Provenance,
    UniversalBatchMixin,
)


class RuleHealthStatus(str, Enum):
    """Operational health classification for a Chronicle YARA-L rule."""
    HEALTHY = "HEALTHY"
    EXECUTION_ERROR = "EXECUTION_ERROR"
    COMPILATION_ERROR = "COMPILATION_ERROR"
    HIGH_LATENCY = "HIGH_LATENCY"
    SILENT_DECAY = "SILENT_DECAY"
    MISCONFIGURED_ALERTING = "MISCONFIGURED_ALERTING"
    DISABLED = "DISABLED"
    UNKNOWN = "UNKNOWN"


@dataclass
class RuleHealthFinding:
    """Actionable finding representing the operational health of a detection rule."""
    rule_id: str
    display_name: str
    rule_owner: str = "CUSTOMER"  # CUSTOMER or GOOGLE
    severity: str = "MEDIUM"
    status: RuleHealthStatus = RuleHealthStatus.HEALTHY
    enabled: bool = True
    alerting: bool = True
    run_frequency: str = "LIVE"
    detection_count_recent: int = 0
    execution_error_count: int = 0
    last_error_message: Optional[str] = None
    ingestion_to_detection_latency_min: Optional[float] = None
    event_to_detection_latency_min: Optional[float] = None
    mitre_tactics: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)
    details: str = ""
    remediation_steps: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)
    # Execution detail (custom rules). ``execution_state`` is the deployment's own state
    # (DEFAULT, LIMITED, PAUSED). ``execution_issue`` is why an EXECUTION_ERROR finding is one:
    # PAUSED (stopped, no detections), LIMITED (throttled), TIMEOUT or ERROR (recent errors).
    execution_state: Optional[str] = None
    execution_issue: Optional[str] = None
    recent_error_count: int = 0
    last_error_time: Optional[str] = None


@dataclass
class RuleHealthReport(UniversalBatchMixin):
    """Comprehensive posture audit report for all SIEM detection rules and curated rulesets.

    ``total_detections_24h`` is the sum of per-rule detection counts over the
    last day for every rule that fired (custom ``ru_`` and curated ``ur_``),
    from one ``detection.detection.rule_id`` dashboard query.
    ``detection_counts_available`` is False when that query failed; then every
    ``detection_count_recent`` is 0 *because it is unknown*. The other
    ``*_available`` flags cover the curated deployments/counts and the two
    curated dashboards; ``telemetry_errors`` lists every failure.
    """
    findings: List[RuleHealthFinding]
    healthy_count: int = 0
    failing_count: int = 0
    decay_count: int = 0
    latency_alert_count: int = 0
    misconfigured_count: int = 0
    disabled_count: int = 0
    unknown_count: int = 0
    total_rules_audited: int = 0
    custom_rules_audited: int = 0
    curated_rulesets_audited: int = 0
    total_detections_24h: int = 0
    rules_firing_24h: int = 0
    execution_errors_considered: int = 0
    error_lookback_days: Optional[int] = None
    recent_error_days: Optional[int] = None
    execution_issue_counts: Dict[str, int] = field(default_factory=dict)
    rules_with_only_old_errors: int = 0
    average_risk_score: float = 0.0
    top_mitre_tactics: List[Dict[str, Any]] = field(default_factory=list)
    top_threat_categories: List[Dict[str, Any]] = field(default_factory=list)
    detection_counts_available: bool = False
    overview_dashboard_available: bool = False
    observability_dashboard_available: bool = False
    curated_available: bool = False
    telemetry_errors: List[str] = field(default_factory=list)
    duration_s: float = 0.0
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def telemetry_available(self) -> bool:
        """True only when per-rule counts and both dashboards were read without errors."""
        return (
            self.detection_counts_available
            and self.overview_dashboard_available
            and self.observability_dashboard_available
            and not self.telemetry_errors
        )

    @property
    def items(self) -> List[RuleHealthFinding]:
        return self.findings


@dataclass
class RuleDecayAssessment:
    """Detailed decay risk assessment and telemetry health evaluation for a single detection rule.

    ``compile_checked`` is True only when ``verifyRuleText`` actually ran for
    the rule; ``compile_check_error`` explains why it did not (API failure or
    missing rule text). ``population_check_errors`` maps UDM fields whose
    population query failed to the error; those fields are not counted as
    unpopulated.
    """
    rule_id: str
    rule_name: str
    dps_score: int
    decay_flags: List[str]
    is_live: bool
    days_stale: int
    detection_count_90d: int
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    unpopulated_fields: List[str] = field(default_factory=list)
    compiler_errors: List[str] = field(default_factory=list)
    recommendation: str = "KEEP_ACTIVE"
    compile_checked: bool = False
    compile_check_error: Optional[str] = None
    population_check_errors: Dict[str, str] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RuleDecayReport(UniversalBatchMixin):
    """Tenant-wide report summarizing detection rule decay, DPS distribution, and telemetry health.

    ``telemetry_available`` is False when the detection-count query failed
    (``telemetry_errors`` says why); SILENT is then not evaluated and each
    assessment carries ``TELEMETRY_UNAVAILABLE``. ``check_errors`` lists
    per-rule compile/population check failures (API errors, not rule defects).
    """
    assessments: List[RuleDecayAssessment]
    total_audited: int = 0
    broken_compilation_count: int = 0
    silent_count: int = 0
    stale_count: int = 0
    unpopulated_count: int = 0
    average_dps: float = 0.0
    lookback_days: int = 90
    telemetry_available: bool = True
    telemetry_errors: List[str] = field(default_factory=list)
    compile_checked_count: int = 0
    population_checked_count: int = 0
    check_errors: List[str] = field(default_factory=list)
    duration_s: float = 0.0
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def items(self) -> List[RuleDecayAssessment]:
        return self.assessments


@dataclass
class RuleSeverity:
    """Severity classification for a detection rule."""
    name: str = ""
    display_name: str = ""


@dataclass
class RuleCompilationDiagnostic:
    """Diagnostic message from YARA-L rule compilation / validation."""
    message: str = ""
    severity: str = ""
    start_line: Optional[int] = None
    start_column: Optional[int] = None
    end_line: Optional[int] = None
    end_column: Optional[int] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RuleValidationResult:
    """Result of YARA-L rule verification / validation."""
    success: bool = False
    diagnostics: List[RuleCompilationDiagnostic] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RuleDeployment:
    """Deployment configuration and status for a Chronicle SIEM rule."""
    name: str = ""
    run_frequency: str = "LIVE"
    execution_state: str = "DEFAULT"
    enabled: bool = False
    alerting: bool = False
    archived: bool = False
    archive_time: str = ""
    last_alert_status_change_time: str = ""
    display_name: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def rule_id(self) -> str:
        parts = self.name.split("/")
        if len(parts) >= 2 and parts[-1] == "deployment":
            return parts[-2]
        return parts[-1] if parts else ""


@dataclass
class RuleDeploymentListResult:
    """Result container for rule deployments across rules."""
    deployments: List[RuleDeployment] = field(default_factory=list)
    next_page_token: Optional[str] = None
    provenance: Dict[str, Any] = field(default_factory=dict)

    @property
    def items(self) -> List[RuleDeployment]:
        return self.deployments


@dataclass
class RuleExecutionError:
    """Execution / runtime error record for a detection rule."""
    name: str = ""
    error_code: int = 0
    error_message: str = ""
    start_time: str = ""
    end_time: str = ""
    rule_resource_name: str = ""
    curated_rule: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def rule_id(self) -> str:
        target = self.rule_resource_name or self.curated_rule
        return target.split("/")[-1] if target else ""


@dataclass
class RuleExecutionErrorListResult(UniversalBatchMixin):
    """Result container for rule execution errors."""
    errors: List[RuleExecutionError] = field(default_factory=list)
    next_page_token: Optional[str] = None
    provenance: Dict[str, Any] = field(default_factory=dict)

    @property
    def items(self) -> List[RuleExecutionError]:
        return self.errors


@dataclass
class RuleSummary:
    """Summary representation of a Chronicle SIEM custom detection rule."""
    name: str
    display_name: str
    author: str = ""
    severity: str = "INFO"
    rule_type: str = "SINGLE_EVENT"
    allowed_run_frequencies: List[str] = field(default_factory=list)
    near_real_time_live_rule_eligible: bool = False
    etag: str = ""
    rule_text_tags: List[str] = field(default_factory=list)
    time_window_duration: str = ""
    create_time: str = ""
    revision_id: str = ""
    run_frequency: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def rule_id(self) -> str:
        return self.name.split("/")[-1].split("@")[0] if self.name else ""


@dataclass
class RuleDetail:
    """Full detail of a Chronicle SIEM detection rule including YARA-L logic."""
    name: str
    display_name: str
    text: str
    revision_id: str = ""
    author: str = ""
    severity: str = "INFO"
    metadata: Dict[str, str] = field(default_factory=dict)
    create_time: str = ""
    revision_create_time: str = ""
    compilation_state: str = "SUCCEEDED"
    rule_type: str = "SINGLE_EVENT"
    allowed_run_frequencies: List[str] = field(default_factory=list)
    etag: str = ""
    near_real_time_live_rule_eligible: bool = False
    inputs_used: Dict[str, Any] = field(default_factory=dict)
    rule_owner: str = "CUSTOMER"
    run_frequency: str = "LIVE"
    rule_language: str = "YARA_L_2_0"
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def rule_id(self) -> str:
        return self.name.split("/")[-1].split("@")[0] if self.name else ""

    @property
    def rule_name(self) -> str:
        """Alias for ``display_name``, matching ``rule_name`` on other rule models."""
        return self.display_name

    @property
    def yara_l_code(self) -> str:
        return self.text

    @property
    def rule_text(self) -> str:
        return self.text


@dataclass
class RuleListResult(UniversalBatchMixin):
    """Result container for listed Chronicle SIEM detection rules."""
    rules: List[RuleSummary] = field(default_factory=list)
    next_page_token: Optional[str] = None
    provenance: Dict[str, Any] = field(default_factory=dict)

    @property
    def items(self) -> List[RuleSummary]:
        return self.rules


@dataclass
class RuleRevisionListResult(UniversalBatchMixin):
    """Result container for listed revisions of a detection rule."""
    rule_id: str
    revisions: List[RuleDetail] = field(default_factory=list)
    next_page_token: Optional[str] = None
    provenance: Dict[str, Any] = field(default_factory=dict)

    @property
    def items(self) -> List[RuleDetail]:
        return self.revisions


@dataclass
class RuleDetectionBucket:
    """Detection count for one rule in one time bucket (UTC)."""
    bucket_start: datetime
    count: int


@dataclass
class RuleDetectionSeries:
    """Per-rule bucketed detection counts, oldest bucket first.

    Only buckets with at least one detection are present (the dashboard query
    returns no row for an empty bucket); consumers that need a dense series
    fill gaps with zero.
    """
    rule_id: str
    rule_name: str = ""
    buckets: List[RuleDetectionBucket] = field(default_factory=list)

    @property
    def total(self) -> int:
        return sum(b.count for b in self.buckets)


@dataclass
class RuleDetection:
    """One detection of a custom rule (``legacy:legacySearchDetections``).

    ``collection_elements`` (references to the matching UDM events, ~8 KB per
    detection) is only populated with ``include_events=True``.
    """
    detection_id: str
    rule_id: str = ""
    rule_name: str = ""
    rule_version: str = ""
    rule_type: str = ""
    severity: str = ""
    alert_state: str = ""
    detection_type: str = ""
    detection_time: Optional[datetime] = None
    created_time: Optional[datetime] = None
    window_start: Optional[datetime] = None
    window_end: Optional[datetime] = None
    description: str = ""
    risk_score: Optional[int] = None
    detection_fields: Dict[str, str] = field(default_factory=dict)
    outcomes: Dict[str, str] = field(default_factory=dict)
    labels: Dict[str, List[str]] = field(default_factory=dict)
    mitre_tactics: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)
    url: str = ""
    collection_elements: Optional[List[Dict[str, Any]]] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RuleDetectionBatch(UniversalBatchMixin):
    """Detections of one custom rule, newest first as returned by the server."""
    _items_field = "detections"
    detections: List[RuleDetection]
    rule_id: str
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    list_basis: Optional[str] = None
    alert_state: Optional[str] = None
    events_included: bool = False
    # True when max_results cut the listing short (more matching detections exist).
    truncated: bool = False
    provenance: Dict[str, Any] = field(default_factory=dict)
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class RuleDetectionSeriesResult(UniversalBatchMixin):
    """Bucketed detection counts for every rule (custom ``ru_`` and curated ``ur_``) that fired."""
    series: List[RuleDetectionSeries] = field(default_factory=list)
    bucket: str = "hour"
    lookback_hours: int = 24
    total_detections: int = 0
    query: str = ""
    raw_row_count: int = 0
    provenance: Dict[str, Any] = field(default_factory=dict)

    @property
    def items(self) -> List[RuleDetectionSeries]:
        return self.series

    def by_rule_id(self) -> Dict[str, RuleDetectionSeries]:
        return {s.rule_id: s for s in self.series}


@dataclass
class RuleCaseEnvironment:
    """Number of distinct SOAR cases a rule produced in one SOAR environment."""
    rule_id: str
    environment: str
    case_count: int
    rule_name: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RuleCaseEnvironmentResult(UniversalBatchMixin):
    """Rule -> SOAR environment join from ``case.alerts.metadata.detection.rule_id`` x ``case.environment``."""
    pairs: List[RuleCaseEnvironment] = field(default_factory=list)
    lookback_days: int = 30
    query: str = ""
    provenance: Dict[str, Any] = field(default_factory=dict)

    @property
    def items(self) -> List[RuleCaseEnvironment]:
        return self.pairs

    def environments_by_rule(self) -> Dict[str, Dict[str, int]]:
        """``{rule_id: {environment: case_count}}``."""
        out: Dict[str, Dict[str, int]] = {}
        for p in self.pairs:
            out.setdefault(p.rule_id, {})[p.environment] = p.case_count
        return out


class RuleConflictType:
    """Standardized conflict and overlap classifications for YARA-L detection rules."""
    REDUNDANCY = "REDUNDANCY"
    OVERLAP = "OVERLAP"
    CONTRADICTION = "CONTRADICTION"
    SCOPE_GAPS = "SCOPE GAPS"


class ConflictSeverityTier:
    """Operational urgency tiers based on Conflict Overlap Score (COS: 0-100)."""
    CRITICAL = "CRITICAL"
    MODERATE = "MODERATE"
    LOW = "LOW / NO OVERLAP"


@dataclass
class RuleConflictPair:
    """Pairwise conflict and overlap comparison between a target rule and a candidate similar rule."""
    target_rule_id: str = ""
    target_rule_name: str = ""
    similar_rule_id: str = ""
    similar_rule_name: str = ""
    similarity_score: float = 0.0
    conflict_type: str = "OVERLAP"
    impact_severity: str = "MEDIUM"
    cos_score: float = 0.0
    similarity_pts: float = 0.0
    conflict_type_pts: float = 0.0
    impact_severity_pts: float = 0.0
    explanation: str = ""
    consolidation_strategy: str = ""
    recommendation: str = ""
    events_overlap: Optional[Dict[str, Any]] = None
    match_overlap: Optional[Dict[str, Any]] = None
    condition_overlap: Optional[Dict[str, Any]] = None
    narrative_source: str = "gemini"
    narrative_error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_rule_id": self.target_rule_id,
            "target_rule_name": self.target_rule_name,
            "similar_rule_id": self.similar_rule_id,
            "similar_rule_name": self.similar_rule_name,
            "similarity_score": self.similarity_score,
            "conflict_type": self.conflict_type,
            "impact_severity": self.impact_severity,
            "cos_score": self.cos_score,
            "similarity_pts": self.similarity_pts,
            "conflict_type_pts": self.conflict_type_pts,
            "impact_severity_pts": self.impact_severity_pts,
            "explanation": self.explanation,
            "consolidation_strategy": self.consolidation_strategy,
            "recommendation": self.recommendation,
            "events_overlap": self.events_overlap,
            "match_overlap": self.match_overlap,
            "condition_overlap": self.condition_overlap,
            "narrative_source": self.narrative_source,
            "narrative_error": self.narrative_error,
        }


@dataclass
class RuleConflictAuditResult:
    """Audit result evaluating all semantic overlaps and conflicts for a single detection rule."""
    rule_id: str = ""
    rule_name: str = ""
    highest_cos: float = 0.0
    severity_tier: str = "LOW / NO OVERLAP"
    conflicts: List[RuleConflictPair] = field(default_factory=list)
    is_live: bool = False
    is_silent: bool = False
    strategic_recommendation: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    provenance: Optional[Provenance] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "highest_cos": self.highest_cos,
            "severity_tier": self.severity_tier,
            "conflicts": [c.to_dict() for c in self.conflicts],
            "is_live": self.is_live,
            "is_silent": self.is_silent,
            "strategic_recommendation": self.strategic_recommendation,
            "timestamp": self.timestamp,
            "provenance": self.provenance.to_dict() if self.provenance else None,
        }


@dataclass
class BatchRuleConflictAuditResult:
    """Summary of batch rule conflict and overlap discovery across tenant rules."""
    total_rules_scanned: int = 0
    total_pairs_evaluated: int = 0
    conflict_counts: Dict[str, int] = field(default_factory=lambda: {
        "REDUNDANCY": 0,
        "OVERLAP": 0,
        "CONTRADICTION": 0,
        "SCOPE GAPS": 0,
    })
    severity_counts: Dict[str, int] = field(default_factory=lambda: {
        "CRITICAL": 0,
        "MODERATE": 0,
        "LOW": 0,
    })
    highest_cos_rules: List[RuleConflictAuditResult] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    provenance: Optional[Provenance] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_rules_scanned": self.total_rules_scanned,
            "total_pairs_evaluated": self.total_pairs_evaluated,
            "conflict_counts": self.conflict_counts,
            "severity_counts": self.severity_counts,
            "highest_cos_rules": [r.to_dict() for r in self.highest_cos_rules],
            "timestamp": self.timestamp,
            "provenance": self.provenance.to_dict() if self.provenance else None,
        }


class RuleSourceType(str, Enum):
    """Origin of a detection rule."""
    CUSTOMER = "CUSTOMER"
    GOOGLE_CURATED = "GOOGLE_CURATED"


@dataclass
class RuleAuditFinding:
    """Actionable assessment of a single detection rule across health, decay, and conflict dimensions."""
    rule_id: str
    display_name: str
    rule_source: str = "CUSTOMER"  # CUSTOMER | GOOGLE_CURATED
    severity: str = "MEDIUM"
    status: RuleHealthStatus = RuleHealthStatus.HEALTHY
    enabled: bool = True
    alerting: bool = True
    run_frequency: str = "LIVE"
    dps_score: Optional[float] = None
    decay_status: Optional[str] = None
    detection_count_90d: int = 0
    execution_error_count: int = 0
    last_error_message: Optional[str] = None
    has_embedding: bool = False
    highest_conflict_cos: float = 0.0
    highest_conflict_type: Optional[str] = None
    shadowed_by_curated_id: Optional[str] = None
    shadowed_by_curated_name: Optional[str] = None
    details: str = ""
    remediation_steps: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "display_name": self.display_name,
            "rule_source": self.rule_source,
            "severity": self.severity,
            "status": self.status.value if isinstance(self.status, Enum) else str(self.status),
            "enabled": self.enabled,
            "alerting": self.alerting,
            "run_frequency": self.run_frequency,
            "dps_score": self.dps_score,
            "decay_status": self.decay_status,
            "detection_count_90d": self.detection_count_90d,
            "execution_error_count": self.execution_error_count,
            "last_error_message": self.last_error_message,
            "has_embedding": self.has_embedding,
            "highest_conflict_cos": self.highest_conflict_cos,
            "highest_conflict_type": self.highest_conflict_type,
            "shadowed_by_curated_id": self.shadowed_by_curated_id,
            "shadowed_by_curated_name": self.shadowed_by_curated_name,
            "details": self.details,
            "remediation_steps": self.remediation_steps,
        }


@dataclass
class RuleAuditReport(UniversalBatchMixin):
    """End-to-end detection repository audit report covering customer and curated rules."""
    findings: List[RuleAuditFinding] = field(default_factory=list)
    total_rules_scanned: int = 0
    customer_rules_count: int = 0
    curated_rules_count: int = 0
    embeddings_synced_count: int = 0
    healthy_count: int = 0
    silent_decay_count: int = 0
    failing_count: int = 0
    misconfigured_count: int = 0
    disabled_count: int = 0
    conflict_count: int = 0
    shadowed_by_curated_count: int = 0
    total_detections_90d: int = 0
    unknown_count: int = 0
    telemetry_available: bool = True
    telemetry_error: Optional[str] = None
    deployments_available: bool = True
    deployments_error: Optional[str] = None
    errors_available: bool = True
    errors_error: Optional[str] = None
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    provenance: Optional[Provenance] = None

    @property
    def items(self) -> List[RuleAuditFinding]:
        return self.findings

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_rules_scanned": self.total_rules_scanned,
            "customer_rules_count": self.customer_rules_count,
            "curated_rules_count": self.curated_rules_count,
            "embeddings_synced_count": self.embeddings_synced_count,
            "healthy_count": self.healthy_count,
            "silent_decay_count": self.silent_decay_count,
            "failing_count": self.failing_count,
            "misconfigured_count": self.misconfigured_count,
            "disabled_count": self.disabled_count,
            "conflict_count": self.conflict_count,
            "shadowed_by_curated_count": self.shadowed_by_curated_count,
            "total_detections_90d": self.total_detections_90d,
            "unknown_count": self.unknown_count,
            "telemetry_available": self.telemetry_available,
            "telemetry_error": self.telemetry_error,
            "deployments_available": self.deployments_available,
            "deployments_error": self.deployments_error,
            "errors_available": self.errors_available,
            "errors_error": self.errors_error,
            "findings": [f.to_dict() for f in self.findings],
            "generated_at": self.generated_at.isoformat() if isinstance(self.generated_at, datetime) else str(self.generated_at),
            "provenance": self.provenance.to_dict() if self.provenance else None,
        }


@dataclass
class MitreCoverageAssessment:
    """Comprehensive strategic MITRE ATT&CK coverage assessment and gap analysis."""

    assessment_id: str = ""
    profile_id: str = "global_baseline"
    profile_name: str = "Global Baseline"
    coverage_score: float = 0.0
    total_baseline_techniques: int = 100
    validated_technique_count: int = 0
    total_rules_evaluated: int = 0
    enabled_rules_count: int = 0
    visibility_tactics_count: int = 0
    detection_tactics_count: int = 0
    visibility_tactics: List[str] = field(default_factory=list)
    covered_tactics: List[str] = field(default_factory=list)
    visibility_gaps: List[str] = field(default_factory=list)
    detection_gaps: List[str] = field(default_factory=list)
    blind_tactics: List[str] = field(default_factory=list)
    critical_techniques: List[Dict[str, Any]] = field(default_factory=list)
    resilient_techniques: List[Dict[str, Any]] = field(default_factory=list)
    fragile_techniques: List[Dict[str, Any]] = field(default_factory=list)
    categorized_logs: Dict[str, List[str]] = field(default_factory=dict)
    score_breakdown: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    provenance: Optional[Provenance] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "assessment_id": self.assessment_id,
            "profile_id": self.profile_id,
            "profile_name": self.profile_name,
            "coverage_score": self.coverage_score,
            "total_baseline_techniques": self.total_baseline_techniques,
            "validated_technique_count": self.validated_technique_count,
            "total_rules_evaluated": self.total_rules_evaluated,
            "enabled_rules_count": self.enabled_rules_count,
            "visibility_tactics_count": self.visibility_tactics_count,
            "detection_tactics_count": self.detection_tactics_count,
            "visibility_tactics": self.visibility_tactics,
            "covered_tactics": self.covered_tactics,
            "visibility_gaps": self.visibility_gaps,
            "detection_gaps": self.detection_gaps,
            "blind_tactics": self.blind_tactics,
            "critical_techniques": self.critical_techniques,
            "resilient_techniques": self.resilient_techniques,
            "fragile_techniques": self.fragile_techniques,
            "categorized_logs": self.categorized_logs,
            "score_breakdown": self.score_breakdown,
            "created_at": self.created_at,
            "provenance": self.provenance.to_dict() if self.provenance and hasattr(self.provenance, "to_dict") else None,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> MitreCoverageAssessment:
        prov = None
        if data.get("provenance") and isinstance(data["provenance"], dict):
            try:
                prov = Provenance.from_dict(data["provenance"])
            except Exception:
                pass
        return cls(
            assessment_id=str(data.get("assessment_id", "")),
            profile_id=str(data.get("profile_id", "global_baseline")),
            profile_name=str(data.get("profile_name", "Global Baseline")),
            coverage_score=float(data.get("coverage_score", 0.0)),
            total_baseline_techniques=int(data.get("total_baseline_techniques", 100)),
            validated_technique_count=int(data.get("validated_technique_count", 0)),
            total_rules_evaluated=int(data.get("total_rules_evaluated", 0)),
            enabled_rules_count=int(data.get("enabled_rules_count", 0)),
            visibility_tactics_count=int(data.get("visibility_tactics_count", 0)),
            detection_tactics_count=int(data.get("detection_tactics_count", 0)),
            visibility_tactics=list(data.get("visibility_tactics", [])),
            covered_tactics=list(data.get("covered_tactics", [])),
            visibility_gaps=list(data.get("visibility_gaps", [])),
            detection_gaps=list(data.get("detection_gaps", [])),
            blind_tactics=list(data.get("blind_tactics", [])),
            critical_techniques=list(data.get("critical_techniques", [])),
            resilient_techniques=list(data.get("resilient_techniques", [])),
            fragile_techniques=list(data.get("fragile_techniques", [])),
            categorized_logs=dict(data.get("categorized_logs", {})),
            score_breakdown=dict(data.get("score_breakdown", {})),
            created_at=data.get("created_at", datetime.now(timezone.utc).isoformat()),
            provenance=prov,
        )


@dataclass
class ThreatDetectionOpportunity:
    """A Threat Detection Opportunity (TDO) generated from threat text.

    ``raw`` is the exact API object; pass it (or this TDO) unchanged to the next stages.
    ``log_type_ingestion`` maps each log type to whether the tenant ingested it in the
    checked window (None when not checked).
    """
    id: str
    summary: str = ""
    tactics: List[str] = field(default_factory=list)
    techniques: List[str] = field(default_factory=list)
    platform: Optional[str] = None
    procedure: Optional[str] = None
    detection_strategy: Optional[str] = None
    log_types: List[str] = field(default_factory=list)
    observables: Dict[str, Any] = field(default_factory=dict)
    supporting_evidence: List[str] = field(default_factory=list)
    log_type_ingestion: Optional[Dict[str, bool]] = None
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def ingested_log_types(self) -> List[str]:
        return [k for k, v in (self.log_type_ingestion or {}).items() if v]

    @property
    def missing_log_types(self) -> List[str]:
        return [k for k, v in (self.log_type_ingestion or {}).items() if not v]


@dataclass
class TdoGenerateResult:
    threat_chars: int
    tdos: List[ThreatDetectionOpportunity] = field(default_factory=list)
    seconds: Optional[float] = None
    warnings: List[str] = field(default_factory=list)


@dataclass
class SyntheticEvent:
    """One generated event: the UDM object, its exact JSON string, and the decoded raw log."""
    udm: Dict[str, Any] = field(default_factory=dict)
    udm_json: str = ""
    raw_log: Optional[str] = None
    event_type: Optional[str] = None
    log_type: Optional[str] = None
    event_timestamp: Optional[str] = None


@dataclass
class SyntheticEventsResult:
    tdo_id: str
    events: List[SyntheticEvent] = field(default_factory=list)
    seconds: Optional[float] = None
    warnings: List[str] = field(default_factory=list)


@dataclass
class CoverageMatch:
    rule_id: str
    rule_name: Optional[str] = None
    feedback_id: Optional[str] = None
    simulation_id: Optional[str] = None
    tdo_id: Optional[str] = None


@dataclass
class RuleCoverageResult:
    """Outcome of evaluating rule coverage for one TDO's synthetic events.

    ``covered`` is None until the evaluation finished; otherwise True when any rule matched.
    """
    tdo_id: str
    event_count: int
    operation: Optional[str] = None
    done: bool = False
    timed_out: bool = False
    covered: Optional[bool] = None
    matches: List[CoverageMatch] = field(default_factory=list)
    seconds: Optional[float] = None
    raw: Dict[str, Any] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)


@dataclass
class GeneratedRuleDraft:
    """A generated YARA-L rule draft (not created in the tenant)."""
    rule_text: str
    rule_name: Optional[str] = None
    meta: Dict[str, str] = field(default_factory=dict)
    feedback_id: Optional[str] = None
    compiles: Optional[bool] = None
    compile_errors: List[str] = field(default_factory=list)


@dataclass
class RuleGenerateResult:
    tdo_id: str
    rules: List[GeneratedRuleDraft] = field(default_factory=list)
    seconds: Optional[float] = None
    warnings: List[str] = field(default_factory=list)

