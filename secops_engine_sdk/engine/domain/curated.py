"""Content packs and curated detections."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

from typing import Any, Dict, List, Optional
from secops_engine_sdk.engine.domain.common import (
    UniversalBatchMixin,
    UniversalDictMixin,
)


# ==============================================================================
# Milestone 5.6: Content Hub (Marketplace) - Content Packs Domain Types
# ==============================================================================


class ContentPackType(str, Enum):
    """Classification of Content Hub Content Packs."""
    ONBOARDING = "ONBOARDING"
    SEC_OPS_USE_CASE = "SEC_OPS_USE_CASE"
    SOAR_LEGACY = "SOAR_LEGACY"
    EXTERNAL = "EXTERNAL"
    PRODUCT = "PRODUCT"
    UNKNOWN = "UNKNOWN"


@dataclass
class ContentPackItem:
    """Individual bundled component within a Content Pack."""
    id: str
    title: str
    item_type: str  # 'playbook', 'integration', 'dashboard', 'ruleset', 'search_query', 'detection_rule'
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ContentPackSummary:
    """Lightweight summary of a Content Hub Content Pack."""
    id: str
    identifier: str
    name: str
    title: str
    pack_type: str
    categories: List[str] = field(default_factory=list)
    description: str = ""
    deployed: bool = False
    custom: bool = False
    community: bool = False
    uploader: str = ""
    playbooks_count: int = 0
    integrations_count: int = 0
    dashboards_count: int = 0
    rulesets_count: int = 0
    queries_count: int = 0
    rules_count: int = 0
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ContentPackDetail:
    """Complete deep-dive composite of a Content Pack with all bundled items."""
    pack: ContentPackSummary
    playbooks: List[ContentPackItem] = field(default_factory=list)
    integrations: List[ContentPackItem] = field(default_factory=list)
    dashboards: List[ContentPackItem] = field(default_factory=list)
    rulesets: List[ContentPackItem] = field(default_factory=list)
    queries: List[ContentPackItem] = field(default_factory=list)
    rules: List[ContentPackItem] = field(default_factory=list)
    pre_guidance: Optional[str] = None
    post_guidance: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ContentPackSearchQuery:
    """Multi-facet filter query for searching Content Hub Content Packs."""
    query: Optional[str] = None
    category: Optional[str] = None
    pack_type: Optional[str] = None
    deployed: Optional[bool] = None
    limit: int = 100


@dataclass
class ContentPackBatch(UniversalBatchMixin):
    """Container for Content Pack search and listing results."""
    results: List[ContentPackSummary]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


# --- Milestone 5.7: Curated Detections Models ---


class CuratedPrecision(str, Enum):
    """Execution and alerting precision modes for Google SecOps Curated Rules."""
    BROAD = "BROAD"
    PRECISE = "PRECISE"
    UNKNOWN = "UNKNOWN"


@dataclass
class MitreAttackMapping:
    """MITRE ATT&CK Framework Tactic or Technique mapping."""
    id: str
    display_name: str
    kind: str = "tactic"  # "tactic" or "technique"


@dataclass
class CuratedRuleSetDeployment:
    """Deployment state for a Curated Rule Set precision mode."""
    precision: str
    enabled: bool
    alerting: bool = False
    resource_name: str = ""


@dataclass
class CuratedRuleSummary:
    """Lightweight metadata for a single Google-curated detection rule."""
    id: str
    title: str
    severity: str
    precision: str
    rule_type: str
    curated_rule_set_id: str
    techniques: List[MitreAttackMapping] = field(default_factory=list)
    description: str = ""
    false_positives: str = ""
    resource_name: str = ""


@dataclass
class CuratedRuleDetail:
    """Complete composite for a Curated Rule, including raw YARA-L logic.

    ``errors`` lists sub-reads that failed (e.g. the Content Hub rule text
    lookup); the affected fields are then empty because they are unknown.
    """
    rule: CuratedRuleSummary
    rule_text: str = ""
    live_status_enabled: bool = False
    tactics: List[MitreAttackMapping] = field(default_factory=list)
    techniques: List[MitreAttackMapping] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)


@dataclass
class CuratedRuleSetSummary:
    """Metadata and MITRE mappings for a Curated Rule Set."""
    id: str
    title: str
    description: str
    category_id: str = ""
    category_name: str = ""
    log_sources: List[str] = field(default_factory=list)
    tactics: List[MitreAttackMapping] = field(default_factory=list)
    techniques: List[MitreAttackMapping] = field(default_factory=list)
    authors: List[str] = field(default_factory=list)
    quota_size: int = 1
    deployments: List[CuratedRuleSetDeployment] = field(default_factory=list)
    detection_count: int = 0
    resource_name: str = ""


@dataclass
class CuratedRuleSetDetail:
    """Deep-inspection composite for a Curated Rule Set.

    ``errors`` lists failed sub-reads (deployments, detection_count,
    member_rules). ``rules_checked`` is False when member rules were not
    requested or their read failed, so an empty ``rules`` is not "no members".
    """
    rule_set: CuratedRuleSetSummary
    rules: List[CuratedRuleSummary] = field(default_factory=list)
    deployments: List[CuratedRuleSetDeployment] = field(default_factory=list)
    detection_count: int = 0
    raw: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    rules_checked: bool = False


@dataclass
class CuratedRuleSearchQuery:
    """Filter parameters for querying Curated Rule Sets."""
    query: Optional[str] = None
    category: Optional[str] = None
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    log_source: Optional[str] = None
    limit: int = 50


@dataclass
class CuratedRuleSetBatch(UniversalBatchMixin):
    """Container for Curated Rule Set search results."""
    results: List[CuratedRuleSetSummary]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class CuratedRuleSetDeploymentRecord:
    """One precision deployment (BROAD/PRECISE) of a Curated Rule Set.

    Read from the bulk ``curatedRuleSets/-/curatedRuleSetDeployments`` list.
    The API omits false booleans (proto3), so a missing ``enabled`` /
    ``alerting`` maps to False. The list response carries no display name;
    ``display_name`` is filled from the rule set catalog when the caller asks
    for the join, and is "" otherwise.
    """
    rule_set_id: str
    category_id: str
    precision: str
    enabled: bool = False
    alerting: bool = False
    display_name: str = ""
    resource_name: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def armed(self) -> bool:
        """Enabled and alerting (detections create alerts)."""
        return self.enabled and self.alerting


@dataclass
class CuratedRuleSetDeploymentListResult(UniversalBatchMixin):
    """All curated rule set precision deployments in the tenant."""
    deployments: List[CuratedRuleSetDeploymentRecord] = field(default_factory=list)
    next_page_token: Optional[str] = None
    pages_fetched: int = 0
    provenance: Dict[str, Any] = field(default_factory=dict)

    @property
    def items(self) -> List[CuratedRuleSetDeploymentRecord]:
        return self.deployments


@dataclass
class CuratedRuleSetListResult(UniversalBatchMixin):
    """Curated Rule Sets read from ``curatedRuleSetCategories/-/curatedRuleSets``."""
    rule_sets: List[CuratedRuleSetSummary] = field(default_factory=list)
    next_page_token: Optional[str] = None
    pages_fetched: int = 0
    provenance: Dict[str, Any] = field(default_factory=dict)

    @property
    def items(self) -> List[CuratedRuleSetSummary]:
        return self.rule_sets


@dataclass
class CuratedRuleListResult(UniversalBatchMixin):
    """Curated rules read from ``curatedRules`` (slow: ~20 s per 100-1000 page)."""
    rules: List[CuratedRuleSummary] = field(default_factory=list)
    next_page_token: Optional[str] = None
    pages_fetched: int = 0
    provenance: Dict[str, Any] = field(default_factory=dict)

    @property
    def items(self) -> List[CuratedRuleSummary]:
        return self.rules


@dataclass
class TenantRuleMetrics:
    """Tenant-wide rule deployment counts and chronicle rules quota usage."""
    total_active_count: int = 0
    total_archived_count: int = 0
    total_live_rule_count: int = 0
    max_live_rule_count: int = 0
    quota_limit: int = 0
    quota_usage: int = 0
    counts_per_type: List[Dict[str, Any]] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CuratedDetectionMetrics:
    """Aggregated detection telemetry and tenant rule quotas."""
    tenant_metrics: TenantRuleMetrics
    top_firing_rulesets: List[Dict[str, Any]] = field(default_factory=list)
    time_interval: Dict[str, str] = field(default_factory=dict)
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class CuratedDetectionHealthReport(UniversalDictMixin):
    """Complete health, deployment, and hygiene audit report for Google SecOps Curated Detections."""
    evaluation_period: Dict[str, Any]
    summary: Dict[str, Any]
    tenant_quotas: Dict[str, Any]
    health_findings: List[Dict[str, Any]]
    top_firing_rulesets: List[Dict[str, Any]]
    newest_rules: List[Dict[str, Any]]
    oldest_rules: List[Dict[str, Any]]
    category_coverage: List[Dict[str, Any]]
    log_source_coverage: List[Dict[str, Any]]
    ruleset_audits: List[Dict[str, Any]]
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def findings(self) -> List[Dict[str, Any]]:
        """Alias for health_findings."""
        return self.health_findings

    @property
    def rulesets(self) -> List[Dict[str, Any]]:
        """Alias for ruleset_audits."""
        return self.ruleset_audits
