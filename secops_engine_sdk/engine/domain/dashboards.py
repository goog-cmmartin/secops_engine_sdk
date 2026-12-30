"""Native dashboards and dashboard health."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

from typing import Any, Dict, List, Optional
from secops_engine_sdk.engine.domain.common import (
    UniversalBatchMixin,
    UniversalDictMixin,
)


# ==========================================
# Milestone 5.9: Dashboards Domain Models
# ==========================================

@dataclass
class DashboardSummary:
    """Lightweight summary of a Google SecOps Native Dashboard."""
    id: str
    name: str
    display_name: str
    description: str
    type: str  # CUSTOM, DEFAULT, etc.
    create_time: str
    update_time: str
    create_user_id: str = ""
    update_user_id: str = ""
    access: str = ""
    charts_count: int = 0
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def dashboard_type(self) -> str:
        """Alias for type."""
        return self.type


@dataclass
class DashboardChartLayout:
    """Grid layout placement coordinates for a dashboard chart widget."""
    start_x: int = 0
    span_x: int = 0
    start_y: int = 0
    span_y: int = 0
    filters_ids: List[str] = field(default_factory=list)


@dataclass
class DashboardQuery:
    """Underlying query definition driving a dashboard chart."""
    id: str
    name: str
    query_text: str
    dialect: str
    time_unit: Optional[str] = None
    time_value: Optional[str] = None
    dashboard_chart: Optional[str] = None
    etag: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DashboardChart:
    """Full detail of a Dashboard Chart Widget."""
    id: str
    name: str
    display_name: str
    description: str
    chart_type: str = ""
    tile_type: str = ""
    data_sources: List[str] = field(default_factory=list)
    visualization: Dict[str, Any] = field(default_factory=dict)
    drill_down_config: Dict[str, Any] = field(default_factory=dict)
    layout: Optional[DashboardChartLayout] = None
    query: Optional[DashboardQuery] = None
    query_name: Optional[str] = None
    etag: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DashboardDetail:
    """Complete composite graph for a Google SecOps Native Dashboard."""
    summary: DashboardSummary
    charts: List[DashboardChart]
    filters: List[Dict[str, Any]] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def display_name(self) -> str:
        """Alias for summary.display_name."""
        return self.summary.display_name if self.summary else ""

    @property
    def id(self) -> str:
        """Alias for summary.id."""
        return self.summary.id if self.summary else ""

    @property
    def dashboard_id(self) -> str:
        """Alias for summary.id."""
        return self.summary.id if self.summary else ""

    @property
    def dashboard_type(self) -> str:
        """Alias for summary.dashboard_type."""
        return self.summary.dashboard_type if self.summary else ""


@dataclass
class DashboardSearchQuery:
    """Query parameters for filtering dashboards."""
    query: Optional[str] = None
    dashboard_type: Optional[str] = None
    limit: int = 50


@dataclass
class DashboardBatch(UniversalBatchMixin):
    """Container for native dashboard discovery results."""
    dashboards: List[DashboardSummary]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class DashboardHealthCheckResult(UniversalDictMixin):
    """Result of a native dashboard operational health check."""
    dashboard_id: str
    query_results: List[Dict[str, Any]]
    summary: str
    errors: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def id(self) -> str:
        return self.dashboard_id

    @property
    def total_queries(self) -> int:
        return len(self.query_results)

    @property
    def successful_queries(self) -> int:
        return sum(1 for r in self.query_results if r.get("success"))

    @property
    def failed_queries(self) -> int:
        return self.total_queries - self.successful_queries


class DashboardHealthStatus(str, Enum):
    """Classification states for Google SecOps Native Dashboards."""
    HEALTHY = "HEALTHY"
    RECENTLY_CREATED = "RECENTLY_CREATED"
    RECENTLY_MODIFIED = "RECENTLY_MODIFIED"
    BROKEN_QUERY = "BROKEN_QUERY"
    EMPTY_DASHBOARD = "EMPTY_DASHBOARD"
    ORPHAN_CHART = "ORPHAN_CHART"
    STALE = "STALE"
    UNKNOWN = "UNKNOWN"


@dataclass
class DashboardHealthFinding:
    """Detailed health, recency, and syntax evaluation for a single dashboard."""
    dashboard_id: str
    display_name: str
    dashboard_type: str  # CUSTOM, CURATED, DEFAULT
    create_user_id: str
    update_user_id: str
    create_time: Optional[datetime]
    update_time: Optional[datetime]
    charts_count: int
    broken_queries_count: int
    status: DashboardHealthStatus
    details: str
    remediation_steps: List[str] = field(default_factory=list)
    broken_query_details: List[Dict[str, Any]] = field(default_factory=list)
    inspection_error: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DashboardHealthReport(UniversalBatchMixin):
    """Comprehensive health and lifecycle audit report for Google SecOps dashboards."""
    total_dashboards_audited: int
    healthy_count: int
    recently_created_count: int
    recently_modified_count: int
    broken_query_count: int
    empty_dashboard_count: int
    stale_count: int
    custom_count: int
    curated_count: int
    findings: List[DashboardHealthFinding] = field(default_factory=list)
    unknown_count: int = 0
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def items(self) -> List[DashboardHealthFinding]:
        return self.findings
