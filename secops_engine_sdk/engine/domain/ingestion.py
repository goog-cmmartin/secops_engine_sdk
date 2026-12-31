"""Feeds, parsers, pipelines, timestamp integrity, log cost, labels, namespaces."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

from typing import Any, Dict, List, Optional
from secops_engine_sdk.engine.domain.common import (
    Provenance,
    UniversalBatchMixin,
)


@dataclass
class FeedSummary:
    """Summary of a push/pull ingestion feed."""
    id: str
    name: str
    display_name: str
    state: str = "UNKNOWN"
    feed_source_type: str = "UNKNOWN"
    log_type: str = "UNKNOWN"
    reference_id: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class FeedDetail:
    """Deep inspection of an ingestion feed with source configuration."""
    summary: FeedSummary
    details: Dict[str, Any] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class FeedWriteResult:
    """Outcome of a feed lifecycle write (create, update, delete, enable, disable, secret).

    ``feed`` / ``previous_feed`` are the feed after / before the action with credential
    fields redacted. ``secret`` is only set by generate_secret (shown once; never in
    ``feed`` or ``raw``).
    """
    action: str
    feed_id: str
    display_name: str = ""
    state: Optional[str] = None
    previous_state: Optional[str] = None
    feed_source_type: str = ""
    log_type: str = ""
    update_mask: Optional[str] = None
    feed: Dict[str, Any] = field(default_factory=dict)
    previous_feed: Dict[str, Any] = field(default_factory=dict)
    secret: Optional[str] = field(default=None, repr=False)
    warnings: List[str] = field(default_factory=list)
    performed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class FeedSearchQuery:
    """Query parameters for filtering feeds."""
    query: Optional[str] = None
    feed_source_type: Optional[str] = None
    log_type: Optional[str] = None
    state: Optional[str] = None
    limit: int = 50


@dataclass
class FeedBatch(UniversalBatchMixin):
    """Container for feed discovery results."""
    feeds: List[FeedSummary]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class FeedHealthStatus(str, Enum):
    """Health classification status for an ingestion feed.

    ``INACTIVE`` covers feeds whose Chronicle ``Feed.state`` is ``INACTIVE``
    (Health Hub reports these as ``Disabled_feed`` / "Feed is disabled"): the
    feed is intentionally not collecting, so it is neither healthy nor failed.
    ``UNKNOWN`` is used for ``STATE_UNSPECIFIED`` or any state value not in
    the documented ``Feed.State`` enum.
    """
    HEALTHY = "HEALTHY"
    IRREGULAR = "IRREGULAR"
    FAILED = "FAILED"
    HIGH_LATENCY = "HIGH_LATENCY"
    SILENT_PUSH_STOP = "SILENT_PUSH_STOP"
    INACTIVE = "INACTIVE"
    UNKNOWN = "UNKNOWN"


@dataclass
class FeedHealthFinding:
    """Actionable finding representing the operational health of a feed."""
    feed_id: str
    feed_name: str
    source_type: str
    log_type: str
    status: FeedHealthStatus
    state: str = "UNKNOWN"
    collector_name: Optional[str] = None
    latency_p95: Optional[str] = None
    last_event_time: Optional[str] = None
    event_count_recent: int = 0
    volume_funnel: Dict[str, int] = field(default_factory=dict)
    quota_rejected_volume_mb: float = 0.0
    quota_limit_mb_per_sec: float = 0.0
    anomaly_description: str = ""
    remediation_steps: List[str] = field(default_factory=list)
    # Health Hub "Health Status by Data Source" row status for this feed
    # (e.g. "Healthy" / "Warning" / "Critical"), None when no row matched.
    health_hub_status: Optional[str] = None
    # True when a Health Hub telemetry row was matched to this feed; False
    # means the classification rests on Feed.state alone.
    telemetry_observed: bool = False
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class FeedHealthReport(UniversalBatchMixin):
    """Comprehensive posture audit report for all ingestion feeds.

    ``health_hub_available`` / ``deep_dive_available`` are False when the
    corresponding curated dashboard could not be read or none of its target
    charts executed; ``telemetry_errors`` lists every dashboard/chart failure.
    A report with ``telemetry_available == False`` is a state-only audit, not
    evidence that feeds are healthy.
    """
    findings: List[FeedHealthFinding]
    healthy_count: int = 0
    irregular_count: int = 0
    failed_count: int = 0
    high_latency_count: int = 0
    inactive_count: int = 0
    unknown_count: int = 0
    quota_rejections_detected: int = 0
    total_feeds_audited: int = 0
    health_hub_available: bool = False
    deep_dive_available: bool = False
    telemetry_errors: List[str] = field(default_factory=list)
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def telemetry_available(self) -> bool:
        """True only when both dashboards were read and no chart failed."""
        return self.health_hub_available and self.deep_dive_available and not self.telemetry_errors

    @property
    def items(self) -> List[FeedHealthFinding]:
        return self.findings


class ParserHealthStatus(str, Enum):
    """Health classification status for a SIEM parser / log type normalizer."""
    HEALTHY = "HEALTHY"
    IRREGULAR = "IRREGULAR"
    FAILED = "FAILED"
    VERSION_DRIFT = "VERSION_DRIFT"
    EXTENSION_CONFLICT = "EXTENSION_CONFLICT"
    INACTIVE_NO_PARSER = "INACTIVE_NO_PARSER"
    UNKNOWN = "UNKNOWN"


@dataclass
class ParserHealthFinding:
    """Actionable finding representing the operational health of a parser or normalizer."""
    log_type: str
    parser_id: str
    status: ParserHealthStatus
    state: str = "UNKNOWN"
    creator_source: str = "UNKNOWN"
    collector_name: Optional[str] = None
    version: str = ""
    latest_version: str = ""
    rollback_available: bool = False
    has_extension: bool = False
    extension_id: Optional[str] = None
    extension_state: Optional[str] = None
    dynamic_parsing_enabled: bool = False
    opted_fields_count: int = 0
    drop_reason_code: Optional[str] = None
    zscore_anomaly_detail: Optional[str] = None
    anomalous_since: Optional[str] = None
    last_normalization_time: Optional[str] = None
    event_latency: Optional[str] = None
    volume_funnel: Dict[str, int] = field(default_factory=dict)
    quota_rejected_volume_mb: float = 0.0
    quota_limit_mb_per_sec: float = 0.0
    anomaly_description: str = ""
    remediation_steps: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ParserHealthReport(UniversalBatchMixin):
    """Comprehensive posture audit report for all SIEM parsers and extensions.

    See ``FeedHealthReport`` for the meaning of the telemetry availability
    fields; they are populated the same way for the parser charts.
    """
    findings: List[ParserHealthFinding]
    healthy_count: int = 0
    irregular_count: int = 0
    failed_count: int = 0
    version_drift_count: int = 0
    extension_conflict_count: int = 0
    quota_rejections_detected: int = 0
    total_parsers_audited: int = 0
    health_hub_available: bool = False
    deep_dive_available: bool = False
    telemetry_errors: List[str] = field(default_factory=list)
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def telemetry_available(self) -> bool:
        """True only when both dashboards were read and no chart failed."""
        return self.health_hub_available and self.deep_dive_available and not self.telemetry_errors

    @property
    def items(self) -> List[ParserHealthFinding]:
        return self.findings


@dataclass
class LogProcessingPipelineSummary:
    """Summary of a Data Processing Pipeline."""
    id: str
    name: str
    display_name: str
    description: str = ""
    streams: List[str] = field(default_factory=list)
    processors_count: int = 0
    bindplane_url: Optional[str] = None
    create_time: str = ""
    update_time: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class LogProcessingPipelineDetail:
    """Deep inspection of a Data Processing Pipeline with transform statements."""
    summary: LogProcessingPipelineSummary
    processors: List[Dict[str, Any]] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class LogProcessingPipelineBatch(UniversalBatchMixin):
    """Container for pipeline discovery results."""
    pipelines: List[LogProcessingPipelineSummary]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class FeedSourceTypeSchema:
    """Schema metadata for a supported feed source type."""
    name: str
    feed_source_type: str
    display_name: str
    description: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class FeedLogTypeSchema:
    """Schema metadata for a log type under a feed source."""
    name: str
    log_type: str
    display_name: str
    supporting_documentation: str = ""
    details_field_schemas_count: int = 0
    details_field_schemas: Optional[List[Dict[str, Any]]] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class FeedSourceTypeBatch(UniversalBatchMixin):
    """Container for feed source types catalog."""
    source_types: List[FeedSourceTypeSchema]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class FeedLogTypeBatch(UniversalBatchMixin):
    """Container for feed log type schemas catalog."""
    feed_source_type: str
    log_types: List[FeedLogTypeSchema]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


# ==============================================================================
# Milestone 5.11: SIEM Settings - Parsers, Log Types, Extensions & Settings
# ==============================================================================

@dataclass
class LogTypeSummary:
    """Summary of a supported ingestion log type catalog entry."""
    name: str
    id: str
    display_name: str
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ForwarderSummary:
    """A forwarder (the forwarder component is deprecated; end of life January 2027)."""
    forwarder_id: str
    name: str
    display_name: Optional[str] = None
    state: Optional[str] = None
    create_time: Optional[str] = None
    update_time: Optional[str] = None
    config: Dict[str, Any] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DataImportResult:
    """Outcome of importing raw logs or UDM events.

    ``verified`` is None when verification was not requested; otherwise True when at
    least ``expected`` records were found by search before the timeout.
    """
    kind: str
    count: int
    batches: int
    log_type: Optional[str] = None
    forwarder: Optional[str] = None
    namespace: Optional[str] = None
    labels: Dict[str, str] = field(default_factory=dict)
    verified: Optional[bool] = None
    found: Optional[int] = None
    verify_seconds: Optional[float] = None
    warnings: List[str] = field(default_factory=list)


@dataclass
class LogTypeBatch(UniversalBatchMixin):
    """Container for log type catalog results."""
    log_types: List[LogTypeSummary]
    total_count: int
    next_page_token: Optional[str] = None
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class ParserSummary:
    """Summary representation of an ingestion parser."""
    name: str
    id: str
    log_type: str
    creator_source: str
    create_time: str
    type: str
    state: str
    release_stage: str
    version: str
    latest_version: str
    rollback_available: bool = False
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ParserDetail:
    """Deep inspection of a parser including decoded Logstash CBN filter code."""
    summary: ParserSummary
    cbn_raw: Optional[str] = None
    cbn_code: Optional[str] = None
    validation_report: Optional[str] = None
    changelogs: Dict[str, Any] = field(default_factory=dict)
    creator_details: Dict[str, Any] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ParserWriteResult:
    """Outcome of a parser lifecycle write (create, copy, activate, deactivate, delete).

    ``state`` / ``validation_*`` describe the parser after the action (``None`` after a
    delete). ``previous_active_parser_ids`` lists parsers that were ACTIVE for the log
    type before an activation or copy (best effort: listing can omit parsers of log
    types without ingestion). ``fallback_parser_id`` is the prebuilt parser that is
    active after a deactivation, when one is known.
    """
    action: str
    log_type: str
    parser_id: str
    parser_name: str = ""
    parser_type: str = ""
    state: Optional[str] = None
    validation_stage: Optional[str] = None
    validation_verdict: Optional[str] = None
    validation_errors: List[str] = field(default_factory=list)
    previous_active_parser_ids: List[str] = field(default_factory=list)
    fallback_parser_id: Optional[str] = None
    warnings: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)
    performed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class ParserExtensionWriteResult:
    """Outcome of a parser extension write (create, activate, delete).

    ``validation_errors`` holds the server's error messages (fetched from the report
    error collections). ``archived_extension_ids`` lists extensions that were LIVE and
    became ARCHIVED when this one was activated (one LIVE extension per log type).
    """
    action: str
    log_type: str
    extension_id: str
    extension_name: str = ""
    state: Optional[str] = None
    validation_verdict: Optional[str] = None
    validation_errors: List[str] = field(default_factory=list)
    validation_skipped: bool = False
    dry_run_results: List[Dict[str, Any]] = field(default_factory=list)
    live_extension_ids: List[str] = field(default_factory=list)
    archived_extension_ids: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)
    performed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class ParserBatch(UniversalBatchMixin):
    """Container for parser discovery results."""
    parsers: List[ParserSummary]
    total_count: int
    next_page_token: Optional[str] = None
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class ParserRunResultEntry:
    """Individual execution result for a single log passed to run_parser."""
    log_text: str
    log_b64: str
    is_success: bool
    error_message: Optional[str] = None
    parsed_events: List[Dict[str, Any]] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ParserRunResult(UniversalBatchMixin):
    """Container for parser run execution results."""
    log_type: str
    entries: List[ParserRunResultEntry]
    total_runs: int
    error_count: int
    success_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class UnparsedLogDiagnostic:
    """Diagnostic analysis of an unparsed raw log."""
    log_id: str
    log_type: str
    display_name: str
    raw_log_preview: str
    error_message: str
    error_category: str
    parser_id: str
    parser_version: str
    parser_creator: str
    raw_log: str = ""
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class UnparsedLogsDiagnosticBatch(UniversalBatchMixin):
    """Batch of diagnostics for unparsed raw logs of a specific log type."""
    log_type: str
    display_name: str
    total_unparsed_found: int
    total_diagnosed: int
    diagnostics: List[UnparsedLogDiagnostic]
    active_parser_summary: Optional[ParserSummary] = None
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class ParserExtensionSummary:
    """Summary representation of a parser extension."""
    name: str
    id: str
    log_type: str
    state: str
    create_time: str
    state_last_changed_time: str
    last_live_time: Optional[str] = None
    has_dynamic_parsing: bool = False
    opted_fields_count: int = 0
    has_cbn_snippet: bool = False
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ParserExtensionDetail:
    """Deep inspection of a parser extension with decoded snippet and sample log."""
    summary: ParserExtensionSummary
    cbn_snippet_raw: Optional[str] = None
    cbn_snippet: Optional[str] = None
    sample_log_raw: Optional[str] = None
    sample_log: Optional[str] = None
    opted_fields: List[Dict[str, str]] = field(default_factory=list)
    validation_report: Optional[str] = None
    extension_validation_report: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ParserExtensionBatch(UniversalBatchMixin):
    """Container for parser extension discovery results."""
    parser_extensions: List[ParserExtensionSummary]
    total_count: int
    next_page_token: Optional[str] = None
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class LogTypeSetting:
    """Autonomous parsing settings for a specific log type."""
    log_type: str
    autonomous_parsing_extraction_type: str
    raw_settings: Dict[str, Any] = field(default_factory=dict)
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class TimestampProgressionState(str, Enum):
    """Classification states for telemetry timestamp and latency progression."""
    NEW = "NEW"
    PREVIOUSLY_KNOWN = "PREVIOUSLY KNOWN"
    RESOLVED = "RESOLVED"
    HEALTHY = "HEALTHY"


@dataclass
class TimestampMetricRow:
    """Aggregated timestamp delta and delay distribution for an individual log type."""
    log_type: str
    total: int = 0
    average_difference_minutes: float = 0.0
    cnt_lt_0_hours: int = 0  # Future events / NTP clock skew
    cnt_0_1_hours: int = 0   # 0-1 hour delay (real-time)
    cnt_1_2_hours: int = 0   # 1-2 hour delay (batching)
    cnt_gt_2_hours: int = 0  # >2 hour delay (severe delay)
    progression_state: str = "HEALTHY"
    is_anomaly: bool = False
    raw: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "log_type": self.log_type,
            "total": self.total,
            "average_difference_minutes": self.average_difference_minutes,
            "cnt_lt_0_hours": self.cnt_lt_0_hours,
            "cnt_0_1_hours": self.cnt_0_1_hours,
            "cnt_1_2_hours": self.cnt_1_2_hours,
            "cnt_gt_2_hours": self.cnt_gt_2_hours,
            "progression_state": self.progression_state,
            "is_anomaly": self.is_anomaly,
        }


@dataclass
class TimestampIntegrityReport(UniversalBatchMixin):
    """Comprehensive tenant audit report for timestamp deltas, clock skews, and pipeline latency."""
    timestamp: str
    days: int
    total_log_types_audited: int = 0
    healthy_count: int = 0
    new_anomalies_count: int = 0
    previously_known_count: int = 0
    resolved_count: int = 0
    total_skewed_events: int = 0
    total_delayed_events: int = 0
    metrics: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    comparative_findings: Dict[str, str] = field(default_factory=dict)
    log_types: List[TimestampMetricRow] = field(default_factory=list)
    top_delayed_log_types: List[TimestampMetricRow] = field(default_factory=list)
    top_skewed_log_types: List[TimestampMetricRow] = field(default_factory=list)
    narrative: str = ""
    narrative_source: str = "gemini"
    narrative_error: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)
    # Run metadata (not part of the persisted Evidence Fabric document).
    persist_requested: bool = False
    persisted: bool = False
    persisted_snapshot_id: Optional[str] = None
    persistence_error: Optional[str] = None
    baseline_available: bool = False
    baseline_error: Optional[str] = None

    def __post_init__(self):
        if not self.metrics and self.log_types:
            for lt in self.log_types:
                lt_name = lt.log_type if hasattr(lt, "log_type") else str(lt.get("log_type", ""))
                self.metrics[lt_name] = {
                    "total": getattr(lt, "total", 0),
                    "average_difference_minutes": getattr(lt, "average_difference_minutes", 0.0),
                    "cnt_lt_0_hours": getattr(lt, "cnt_lt_0_hours", 0),
                    "cnt_0_1_hours": getattr(lt, "cnt_0_1_hours", 0),
                    "cnt_1_2_hours": getattr(lt, "cnt_1_2_hours", 0),
                    "cnt_gt_2_hours": getattr(lt, "cnt_gt_2_hours", 0),
                }

    @property
    def items(self) -> List[TimestampMetricRow]:
        return self.log_types

    def to_dict(self, include_run_metadata: bool = True) -> Dict[str, Any]:
        data = {
            "timestamp": self.timestamp,
            "days": self.days,
            "total_log_types_audited": self.total_log_types_audited,
            "healthy_count": self.healthy_count,
            "new_anomalies_count": self.new_anomalies_count,
            "previously_known_count": self.previously_known_count,
            "resolved_count": self.resolved_count,
            "total_skewed_events": self.total_skewed_events,
            "total_delayed_events": self.total_delayed_events,
            "metrics": self.metrics,
            "comparative_findings": self.comparative_findings,
            "log_types": [lt.to_dict() for lt in self.log_types],
            "top_delayed_log_types": [lt.to_dict() for lt in self.top_delayed_log_types],
            "top_skewed_log_types": [lt.to_dict() for lt in self.top_skewed_log_types],
            "narrative": self.narrative,
            "narrative_source": self.narrative_source,
            "narrative_error": self.narrative_error,
        }
        if include_run_metadata:
            data["run_metadata"] = {
                "persist_requested": self.persist_requested,
                "persisted": self.persisted,
                "persisted_snapshot_id": self.persisted_snapshot_id,
                "persistence_error": self.persistence_error,
                "baseline_available": self.baseline_available,
                "baseline_error": self.baseline_error,
                "narrative_source": self.narrative_source,
                "narrative_error": self.narrative_error,
            }
        return data


class LogPricingTier(str, Enum):
    """Google SecOps ingestion pricing tiers (USD per GB)."""
    STANDARD = "STANDARD"          # $1.95/GB
    ENTERPRISE = "ENTERPRISE"      # $2.40/GB
    ENTERPRISE_PLUS = "ENTERPRISE_PLUS"  # $4.60/GB

    @property
    def rate_per_gb(self) -> float:
        rates = {
            LogPricingTier.STANDARD: 1.95,
            LogPricingTier.ENTERPRISE: 2.40,
            LogPricingTier.ENTERPRISE_PLUS: 4.60,
        }
        return rates.get(self, 2.40)


@dataclass
class LogTypeCostMetric:
    """Ingestion volume, event sizing, and multi-tier cost metrics for a single log type."""
    log_type: str
    event_count: int = 0
    volume_bytes: int = 0
    volume_gb_decimal: float = 0.0      # bytes / 10^9
    volume_gib_binary: float = 0.0       # bytes / 2^30
    avg_event_size_bytes: float = 0.0    # volume_bytes / event_count
    is_bloated: bool = False             # avg_event_size_bytes > bloat threshold (e.g. 2048 bytes)
    cost_standard: float = 0.0           # volume_gb_decimal * $1.95
    cost_enterprise: float = 0.0         # volume_gb_decimal * $2.40
    cost_enterprise_plus: float = 0.0    # volume_gb_decimal * $4.60
    pct_total_volume: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "log_type": self.log_type,
            "event_count": self.event_count,
            "volume_bytes": self.volume_bytes,
            "volume_gb_decimal": round(self.volume_gb_decimal, 3),
            "volume_gib_binary": round(self.volume_gib_binary, 3),
            "avg_event_size_bytes": round(self.avg_event_size_bytes, 1),
            "is_bloated": self.is_bloated,
            "cost_standard": round(self.cost_standard, 2),
            "cost_enterprise": round(self.cost_enterprise, 2),
            "cost_enterprise_plus": round(self.cost_enterprise_plus, 2),
            "pct_total_volume": round(self.pct_total_volume, 2),
        }


@dataclass
class FinOpsRecommendation:
    """Actionable FinOps reduction recommendation for an expensive or bloated log source."""
    log_type: str
    category: str  # e.g., "UPSTREAM_DROP_FILTER", "PROXY_NOISE_PRUNING", "SAMPLING_AGGREGATION", "PARSER_NORMALIZATION"
    title: str
    description: str
    potential_volume_savings_gb: float = 0.0
    potential_monthly_savings_usd: float = 0.0
    implementation_guidance: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "log_type": self.log_type,
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "potential_volume_savings_gb": round(self.potential_volume_savings_gb, 2),
            "potential_monthly_savings_usd": round(self.potential_monthly_savings_usd, 2),
            "implementation_guidance": self.implementation_guidance,
        }


@dataclass
class LogCostAnalysisReport(UniversalBatchMixin):
    """Holistic tenant ingestion cost, event sizing, and FinOps optimization report."""
    lookback_window: str = "7d"
    pricing_tier: str = "ENTERPRISE"
    total_events: int = 0
    total_volume_bytes: int = 0
    total_volume_gb: float = 0.0
    total_volume_gib: float = 0.0
    total_projected_monthly_spend_standard: float = 0.0
    total_projected_monthly_spend_enterprise: float = 0.0
    total_projected_monthly_spend_enterprise_plus: float = 0.0
    metrics_by_log_type: List[LogTypeCostMetric] = field(default_factory=list)
    top_volume_drivers: List[LogTypeCostMetric] = field(default_factory=list)
    bloated_sources: List[LogTypeCostMetric] = field(default_factory=list)
    recommendations: List[FinOpsRecommendation] = field(default_factory=list)
    total_potential_savings_usd: float = 0.0
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    provenance: Optional[Provenance] = None

    @property
    def items(self) -> List[LogTypeCostMetric]:
        return self.metrics_by_log_type

    def to_dict(self) -> Dict[str, Any]:
        return {
            "lookback_window": self.lookback_window,
            "pricing_tier": self.pricing_tier,
            "total_events": self.total_events,
            "total_volume_bytes": self.total_volume_bytes,
            "total_volume_gb": round(self.total_volume_gb, 3),
            "total_volume_gib": round(self.total_volume_gib, 3),
            "total_projected_monthly_spend_standard": round(self.total_projected_monthly_spend_standard, 2),
            "total_projected_monthly_spend_enterprise": round(self.total_projected_monthly_spend_enterprise, 2),
            "total_projected_monthly_spend_enterprise_plus": round(self.total_projected_monthly_spend_enterprise_plus, 2),
            "metrics_by_log_type": [m.to_dict() for m in self.metrics_by_log_type],
            "top_volume_drivers": [m.to_dict() for m in self.top_volume_drivers],
            "bloated_sources": [m.to_dict() for m in self.bloated_sources],
            "recommendations": [r.to_dict() for r in self.recommendations],
            "total_potential_savings_usd": round(self.total_potential_savings_usd, 2),
            "generated_at": self.generated_at.isoformat() if isinstance(self.generated_at, datetime) else str(self.generated_at),
            "provenance": self.provenance.to_dict() if self.provenance else None,
        }


@dataclass
class IngestionLabelMetric:
    """Telemetry metrics and classification for an active ingestion label key."""
    label_key: str
    log_types: List[str] = field(default_factory=list)
    event_count: int = 0
    is_auto_generated: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "label_key": self.label_key,
            "log_types": self.log_types,
            "event_count": self.event_count,
            "is_auto_generated": self.is_auto_generated,
        }


@dataclass
class NamespaceMetric:
    """Telemetry metrics and classification for an active UDM namespace."""
    namespace: str
    log_types: List[str] = field(default_factory=list)
    event_count: int = 0
    is_network_rfc1918_relevant: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "namespace": self.namespace,
            "log_types": self.log_types,
            "event_count": self.event_count,
            "is_network_rfc1918_relevant": self.is_network_rfc1918_relevant,
        }


@dataclass
class UntaggedTelemetrySummary:
    """Log types with unlabelled or default-namespace telemetry volume."""
    log_type: str
    unlabelled_event_count: int = 0
    untagged_namespace_event_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "log_type": self.log_type,
            "unlabelled_event_count": self.unlabelled_event_count,
            "untagged_namespace_event_count": self.untagged_namespace_event_count,
        }


@dataclass
class DataRbacLabelReference:
    """Audit metric evaluating Data RBAC label query coverage against live telemetry."""
    label_id: str
    display_name: str
    udm_query: str
    extracted_label_keys: List[str] = field(default_factory=list)
    extracted_namespaces: List[str] = field(default_factory=list)
    is_telemetry_backed: bool = False
    status: str = "ACTIVE_MATCH"  # "ACTIVE_MATCH", "UNREFERENCED_IN_TELEMETRY", "SYNTAX_MISMATCH"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "label_id": self.label_id,
            "display_name": self.display_name,
            "udm_query": self.udm_query,
            "extracted_label_keys": self.extracted_label_keys,
            "extracted_namespaces": self.extracted_namespaces,
            "is_telemetry_backed": self.is_telemetry_backed,
            "status": self.status,
        }


@dataclass
class NamespaceLabelHygieneFinding:
    """Actionable hygiene finding for telemetry tagging or Data RBAC alignment."""
    finding_id: str
    category: str  # "DATA_RBAC_GAP", "MISSING_INGESTION_LABELS", "RFC1918_OVERLAP_RISK", "INCONSISTENT_TAGGING"
    severity: str  # "HIGH", "MEDIUM", "LOW", "INFO"
    title: str
    description: str
    affected_log_types: List[str] = field(default_factory=list)
    remediation_guidance: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "affected_log_types": self.affected_log_types,
            "remediation_guidance": self.remediation_guidance,
        }


@dataclass
class NamespaceLabelAnalysisReport(UniversalBatchMixin):
    """Holistic tenant report on Ingestion Labels, Namespaces, and Data RBAC alignment."""
    lookback_window: str = "7d"
    total_labelled_events: int = 0
    total_namespaced_events: int = 0
    total_untagged_events: int = 0
    active_ingestion_labels: List[IngestionLabelMetric] = field(default_factory=list)
    active_namespaces: List[NamespaceMetric] = field(default_factory=list)
    untagged_telemetry: List[UntaggedTelemetrySummary] = field(default_factory=list)
    data_rbac_references: List[DataRbacLabelReference] = field(default_factory=list)
    findings: List[NamespaceLabelHygieneFinding] = field(default_factory=list)
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    provenance: Optional[Provenance] = None

    @property
    def items(self) -> List[NamespaceLabelHygieneFinding]:
        return self.findings

    def to_dict(self) -> Dict[str, Any]:
        return {
            "lookback_window": self.lookback_window,
            "total_labelled_events": self.total_labelled_events,
            "total_namespaced_events": self.total_namespaced_events,
            "total_untagged_events": self.total_untagged_events,
            "active_ingestion_labels": [m.to_dict() for m in self.active_ingestion_labels],
            "active_namespaces": [m.to_dict() for m in self.active_namespaces],
            "untagged_telemetry": [u.to_dict() for u in self.untagged_telemetry],
            "data_rbac_references": [r.to_dict() for r in self.data_rbac_references],
            "findings": [f.to_dict() for f in self.findings],
            "generated_at": self.generated_at.isoformat() if isinstance(self.generated_at, datetime) else str(self.generated_at),
            "provenance": self.provenance.to_dict() if self.provenance else None,
        }
