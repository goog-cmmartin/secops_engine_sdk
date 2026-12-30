"""Tenant settings, data RBAC, enrichment, identity, and telemetry profiling."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from typing import Any, Dict, List, Optional
from secops_engine_sdk.engine.domain.common import (
    UniversalBatchMixin,
)


# =============================================================================
# Milestone 5.10: SIEM Settings, Feeds, Pipelines & Feed Schemas Domain Models
# =============================================================================

@dataclass
class ManagedDomain:
    """Approved email domain for report deliveries and alerts."""
    domain: str
    added_time: str = ""
    added_by: str = ""


@dataclass
class ManagedDomainSettings:
    """Container for managed email domain settings."""
    domains: List[ManagedDomain]
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


# --------------------------------------------------------------------------
# Milestone 5.12: SIEM Settings - Preview Features & Data RBAC
# --------------------------------------------------------------------------


@dataclass
class PreviewFeatureSummary:
    """Summary of a preview feature flag in Google SecOps."""
    name: str
    id: str
    display_name: str
    description: str
    enabled: bool
    stage: str
    public_documentation_link: str
    expected_retirement_date: Optional[Dict[str, int]] = None
    update_time: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PreviewFeatureBatch(UniversalBatchMixin):
    """Container for preview features discovery."""
    features: List[PreviewFeatureSummary]
    total_count: int
    enabled_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class DataAccessScopeSummary:
    """Summary of a Data Access Scope (RBAC)."""
    name: str
    id: str
    display_name: str
    description: str
    allow_all: bool
    allowed_labels_count: int
    denied_labels_count: int
    author: str
    last_editor: str
    create_time: str
    update_time: str
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DataAccessScopeDetail:
    """Deep inspection of a Data Access Scope including label attachments."""
    summary: DataAccessScopeSummary
    allowed_data_access_labels: List[Dict[str, Any]] = field(default_factory=list)
    denied_data_access_labels: List[Dict[str, Any]] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class DataAccessScopeBatch(UniversalBatchMixin):
    """Container for Data Access Scope search results."""
    scopes: List[DataAccessScopeSummary]
    total_count: int
    global_scope_granted: bool = False
    next_page_token: Optional[str] = None
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class DataAccessLabelSummary:
    """Summary of a Data Access Label with UDM filter query."""
    name: str
    id: str
    display_name: str
    description: str
    udm_query: str
    author: str
    last_editor: str
    create_time: str
    update_time: str
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DataAccessLabelDetail:
    """Deep inspection of a Data Access Label configuration."""
    summary: DataAccessLabelSummary
    details: Dict[str, Any] = field(default_factory=dict)
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class DataAccessLabelBatch(UniversalBatchMixin):
    """Container for Data Access Label search results."""
    labels: List[DataAccessLabelSummary]
    total_count: int
    next_page_token: Optional[str] = None
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class EnvironmentScopeSummary:
    """Summary of a SOAR multi-tenant environment and its bound Data Access Scopes."""
    name: str
    id: str
    display_name: str
    description: str
    contact: str
    contact_emails: str
    data_access_scopes: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class EnvironmentScopeBatch(UniversalBatchMixin):
    """Container for SOAR environment scope search results."""
    environments: List[EnvironmentScopeSummary]
    total_count: int
    next_page_token: Optional[str] = None
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


# -----------------------------------------------------------------------------
# Milestone 5.13: Remaining SIEM Settings & Enrichment Controls Domain Models
# -----------------------------------------------------------------------------

@dataclass
class EnrichmentCombinationRecord:
    """A supported enrichment type, target log type, and source combination."""
    enrichment_type: str
    target_log_type: str
    source_log_type: Optional[str] = None
    external_source: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class EnrichmentCombinationBatch(UniversalBatchMixin):
    """Container for available enrichment combinations."""
    name: str
    records: List[EnrichmentCombinationRecord]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class EnrichmentControlSummary:
    """Summary of a deployed enrichment control blocking entity enrichment."""
    id: str
    name: str
    enrichment_type: str
    target_log_type: str
    source: str
    description: str
    records_count: int
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class EnrichmentControlDetail:
    """Full detail of a deployed enrichment control including timing records."""
    summary: EnrichmentControlSummary
    records: List[Dict[str, Any]] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class EnrichmentControlBatch(UniversalBatchMixin):
    """Container for search/list results of deployed enrichment controls."""
    controls: List[EnrichmentControlSummary]
    total_count: int
    next_page_token: Optional[str] = None
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class GeminiAgentSettings:
    """Configuration settings for the Gemini Triage & Investigation Agent."""
    name: str
    auto_investigation_enabled: bool
    alert_filter: str
    auto_investigation_delay: str
    auto_quota_limit: str
    manual_quota_limit: str
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class EntityRiskConfig:
    """Entity Risk Scoring (UEBA) configuration parameters."""
    name: str
    default_detection_risk_score: int
    default_alert_risk_score: int
    default_weighting_factor: float
    default_closed_alert_coefficient: float
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class TenantInstanceDetails:
    """Root tenant instance metadata, endpoints, and configuration flags."""
    id: str
    name: str
    state: str
    display_name: str
    customer_code: str
    create_time: str
    secops_urls: List[str] = field(default_factory=list)
    secops_ui_enabled: bool = False
    data_rbac_enabled: bool = False
    triage_agent_enabled: bool = False
    frontend_paths: List[Dict[str, str]] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ChronicleIamMember:
    """Individual or principal granted an IAM role in Google Cloud."""
    raw_member: str
    member_type: str  # user, group, serviceAccount, workforcePool, domain, other
    principal_id: str


@dataclass(frozen=True)
class ChronicleIamRoleBinding:
    """An IAM binding granting a Chronicle-related role to one or more members."""
    role: str
    role_title: str
    is_custom: bool
    members: List[str] = field(default_factory=list)
    condition: Optional[Dict[str, Any]] = None


@dataclass(frozen=True)
class ChronicleCustomRole:
    """A project-level custom IAM role containing chronicle.* permissions."""
    role_name: str
    title: str
    description: str
    stage: str
    chronicle_permissions: List[str] = field(default_factory=list)
    total_permissions_count: int = 0


@dataclass(frozen=True)
class IdentityGovernanceReport:
    """Comprehensive Identity & Access Governance report for a SecOps project."""
    project_id: str
    timestamp: str
    chronicle_bindings: List[ChronicleIamRoleBinding] = field(default_factory=list)
    custom_roles: List[ChronicleCustomRole] = field(default_factory=list)
    total_privileged_users: int = 0
    total_groups: int = 0
    total_service_accounts: int = 0
    total_workforce_pools: int = 0
    inventory_summary: Optional[Dict[str, Any]] = None


@dataclass
class IdentityFidelityMetric:
    """Density of distinct identity keys populated across a log type in events."""
    log_type: str
    principal_user_id: int = 0
    principal_user_email_address: int = 0
    principal_user_windows_sid: int = 0
    principal_user_product_object_id: int = 0
    target_user_id: int = 0
    target_user_email_address: int = 0
    target_user_windows_sid: int = 0
    target_user_product_object_id: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "log_type": self.log_type,
            "principal_user_id": self.principal_user_id,
            "principal_user_email_address": self.principal_user_email_address,
            "principal_user_windows_sid": self.principal_user_windows_sid,
            "principal_user_product_object_id": self.principal_user_product_object_id,
            "target_user_id": self.target_user_id,
            "target_user_email_address": self.target_user_email_address,
            "target_user_windows_sid": self.target_user_windows_sid,
            "target_user_product_object_id": self.target_user_product_object_id,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> IdentityFidelityMetric:
        return cls(
            log_type=str(data.get("log_type", "UNKNOWN")),
            principal_user_id=int(data.get("principal_user_id", 0) or 0),
            principal_user_email_address=int(data.get("principal_user_email_address", 0) or 0),
            principal_user_windows_sid=int(data.get("principal_user_windows_sid", 0) or 0),
            principal_user_product_object_id=int(data.get("principal_user_product_object_id", 0) or 0),
            target_user_id=int(data.get("target_user_id", 0) or 0),
            target_user_email_address=int(data.get("target_user_email_address", 0) or 0),
            target_user_windows_sid=int(data.get("target_user_windows_sid", 0) or 0),
            target_user_product_object_id=int(data.get("target_user_product_object_id", 0) or 0),
        )


@dataclass
class EntityGraphSource:
    """Provenance and longevity metrics of entity graph bindings."""
    log_type: str
    entity_source: str
    vendor_name: str
    product_name: str
    total_entities: int = 0
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "log_type": self.log_type,
            "entity_source": self.entity_source,
            "vendor_name": self.vendor_name,
            "product_name": self.product_name,
            "total_entities": self.total_entities,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> EntityGraphSource:
        return cls(
            log_type=str(data.get("log_type", "UNKNOWN")),
            entity_source=str(data.get("entity_source", "")),
            vendor_name=str(data.get("vendor_name", "")),
            product_name=str(data.get("product_name", "")),
            total_entities=int(data.get("total_entities", data.get("total", 0)) or 0),
            first_seen=data.get("first_seen"),
            last_seen=data.get("last_seen"),
        )


@dataclass
class LogSourceVolumeMetric:
    """Volume baseline and time range metrics for an ingested log type."""
    log_type: str
    event_count: int = 0
    earliest_event: Optional[str] = None
    latest_event: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "log_type": self.log_type,
            "event_count": self.event_count,
            "earliest_event": self.earliest_event,
            "latest_event": self.latest_event,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> LogSourceVolumeMetric:
        return cls(
            log_type=str(data.get("log_type", "UNKNOWN")),
            event_count=int(data.get("event_count", 0) or 0),
            earliest_event=data.get("earliest_event"),
            latest_event=data.get("latest_event"),
        )


@dataclass
class TenantTelemetryProfile:
    """Comprehensive tenant telemetry cartography profile combining graph, identity, and volume."""
    profiled_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    observation_window_days: int = 7
    identity_metrics: List[IdentityFidelityMetric] = field(default_factory=list)
    graph_sources: List[EntityGraphSource] = field(default_factory=list)
    volume_metrics: List[LogSourceVolumeMetric] = field(default_factory=list)
    total_events_observed: int = 0
    total_graph_entities_observed: int = 0
    summary: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "profiled_at": self.profiled_at,
            "observation_window_days": self.observation_window_days,
            "identity_metrics": [m.to_dict() for m in self.identity_metrics],
            "graph_sources": [g.to_dict() for g in self.graph_sources],
            "volume_metrics": [v.to_dict() for v in self.volume_metrics],
            "total_events_observed": self.total_events_observed,
            "total_graph_entities_observed": self.total_graph_entities_observed,
            "summary": self.summary,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> TenantTelemetryProfile:
        return cls(
            profiled_at=data.get("profiled_at", datetime.now(timezone.utc).isoformat()),
            observation_window_days=int(data.get("observation_window_days", 7)),
            identity_metrics=[IdentityFidelityMetric.from_dict(m) for m in data.get("identity_metrics", [])],
            graph_sources=[EntityGraphSource.from_dict(g) for g in data.get("graph_sources", [])],
            volume_metrics=[LogSourceVolumeMetric.from_dict(v) for v in data.get("volume_metrics", [])],
            total_events_observed=int(data.get("total_events_observed", 0)),
            total_graph_entities_observed=int(data.get("total_graph_entities_observed", 0)),
            summary=data.get("summary", ""),
        )
