"""Detection tuning and findings refinements."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from typing import Any, Dict, List, Optional
from secops_engine_sdk.engine.domain.common import (
    UniversalBatchMixin,
)


# --- Detection Tuning & UDM Findings Refinements Models ---

@dataclass
class NoisyRuleRecord:
    """Individual rule noise profile aggregated from live detection telemetry."""
    rule_id: str
    rule_name: str
    rule_type: str  # "GOOGLE_MANAGED", "CUSTOMER", or "OTHER"
    alert_state: str  # "ALERTING", "NOT_ALERTING", etc.
    detection_count: int
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_curated(self) -> bool:
        return self.rule_type in ("GOOGLE_MANAGED", "GOOGLE_CURATED") or self.rule_id.startswith("ur_")


@dataclass
class NoisyRulesBatch(UniversalBatchMixin):
    """Ranked leaderboard of noisy detection rules."""
    rules: List[NoisyRuleRecord] = field(default_factory=list)
    total_detections: int = 0
    time_window: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)

    def __iter__(self):
        return iter(self.rules)

    def __len__(self):
        return len(self.rules)


@dataclass
class EntityCardinalityRecord:
    """Distinct entity value and its detection frequency count."""
    value: str
    count: int
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DimensionCardinality:
    """Distribution for a specific UDM entity subfield dimension.

    ``error`` is set when the dimension query failed; ``records`` is then
    empty because the distribution is unknown, not because it is empty.
    """
    dimension: str  # e.g. "principal_ip", "target_hostname", "user_id"
    subfield_path: str
    records: List[EntityCardinalityRecord] = field(default_factory=list)
    total_distinct_values: int = 0
    error: Optional[str] = None


@dataclass
class EntityCardinalityReport(UniversalBatchMixin):
    """Multi-dimensional entity cardinality distribution for a detection rule.

    ``query_errors`` lists every failed dimension query (``dimension: error``).
    """
    rule_id: str
    rule_name: str = ""
    dimensions: List[DimensionCardinality] = field(default_factory=list)
    time_window: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)
    query_errors: List[str] = field(default_factory=list)

    @property
    def items(self) -> List[DimensionCardinality]:
        return self.dimensions

    def __iter__(self):
        return iter(self.dimensions)

    def __len__(self):
        return len(self.dimensions)


@dataclass
class RuleCaseHistoryRecord:
    """SOAR case record associated with a detection rule.

    ``case_name`` is the case resource UUID (``case.name``). ``soar_case_id``
    is the numeric SOAR case ID shown in the UI, read from
    ``case.response_platform_info.response_platform_id`` (verified live:
    platform type ``RESPONSE_PLATFORM_TYPE_SIEMPLIFY``, values like ``19950``).
    """
    case_name: str
    display_name: str
    status: str
    close_reason: str
    root_cause: str
    rule_id: str
    raw: Dict[str, Any] = field(default_factory=dict)
    environment: str = ""
    soar_case_id: str = ""
    response_platform_type: str = ""


@dataclass
class RuleCaseHistoryBatch(UniversalBatchMixin):
    """Batch of SOAR cases associated with a detection rule."""
    cases: List[RuleCaseHistoryRecord] = field(default_factory=list)
    rule_id: str = ""
    total_cases: int = 0
    raw: Dict[str, Any] = field(default_factory=dict)

    def __iter__(self):
        return iter(self.cases)

    def __len__(self):
        return len(self.cases)


@dataclass
class FindingsRefinementSummary:
    """Summary of a Google SecOps UDM Findings Refinement exclusion."""
    id: str
    name: str
    display_name: str
    type: str  # "DETECTION_EXCLUSION"
    query: str
    curated_rule_ids: List[str] = field(default_factory=list)
    create_time: Optional[datetime] = None
    update_time: Optional[datetime] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class FindingsRefinementBatch(UniversalBatchMixin):
    """Batch of tenant UDM findings refinements."""
    refinements: List[FindingsRefinementSummary] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)

    def __iter__(self):
        return iter(self.refinements)

    def __len__(self):
        return len(self.refinements)


@dataclass
class FindingsRefinementTestResult:
    """Dry-run impact simulation metrics for a findings refinement exclusion."""
    curated_rule_id: str
    query: str
    total_detections: int
    excluded_detections: int
    suppression_ratio: float  # e.g. 0.3137 for 31.37%
    raw: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class DetectionTuningReport:
    """Comprehensive diagnostic and tuning report for a noisy detection rule."""
    rule_id: str
    rule_name: str
    rule_type: str  # "GOOGLE_MANAGED" or "CUSTOMER"
    rule_text: str
    total_detections_baseline: int
    entity_cardinality: EntityCardinalityReport
    linked_cases: RuleCaseHistoryBatch
    proposed_refinement_query: str
    dry_run_impact: Optional[FindingsRefinementTestResult] = None
    validation_status: str = "PENDING"
    validation_errors: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_curated(self) -> bool:
        return self.rule_type in ("GOOGLE_MANAGED", "GOOGLE_CURATED") or self.rule_id.startswith("ur_")


@dataclass
class CorrelatedDetectionSample:
    """A multi-attribute correlated detection sample isolating benign administrative activity."""
    user: str
    command_line: str
    hostname: str
    ip: str
    hash_val: str = ""
    count: int = 0
    last_seen: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CorrelatedSamplingBatch(UniversalBatchMixin):
    """Batch of correlated detection event samples for a rule.

    ``query_errors`` lists failed sample queries (primary process-tuple query,
    network fallback). If every query fails the workflow raises instead.
    """
    rule_id: str
    rule_name: str
    samples: List[CorrelatedDetectionSample] = field(default_factory=list)
    total_samples: int = 0
    time_window: str = "14d"
    raw: Dict[str, Any] = field(default_factory=dict)
    query_errors: List[str] = field(default_factory=list)

    @property
    def items(self) -> List[CorrelatedDetectionSample]:
        return self.samples


@dataclass
class MultiFactorExclusion:
    """A safe, multi-factor exclusion filter targeting benign background activity."""
    rule_id: str
    rule_name: str
    factors: Dict[str, str]
    yara_l_condition: str
    udm_refinement_query: str
    is_multi_factor: bool
    safety_guardrail_passed: bool
    guardrail_notes: List[str] = field(default_factory=list)


@dataclass
class DetectionTuningProposal:
    """Complete tuning proposal with quantitative impact projections and compiler verification."""
    proposal_id: str
    rule_id: str
    rule_name: str
    rule_type: str
    status: str
    unsuppressed_trigger_count: int
    projected_suppressed_count: int
    noise_reduction_pct: float
    preserved_real_alerts: int
    multi_factor_exclusion: Optional[MultiFactorExclusion] = None
    entity_distribution: List[Dict[str, Any]] = field(default_factory=list)
    correlated_samples: List[CorrelatedDetectionSample] = field(default_factory=list)
    unified_diff: str = ""
    original_rule_text: str = ""
    tuned_rule_text: str = ""
    compiler_verified: bool = False
    compiler_errors: List[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    raw: Dict[str, Any] = field(default_factory=dict)
