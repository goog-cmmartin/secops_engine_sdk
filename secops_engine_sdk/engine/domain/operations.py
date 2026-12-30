"""Cloud logging/monitoring results, ingestion metrics, cloud status."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from typing import Any, Dict, List, Optional
from secops_engine_sdk.engine.domain.common import (
    UniversalBatchMixin,
)


@dataclass
class GcpLogEntry:
    """Individual Google Cloud Logging entry relating to SecOps operations or audit activity."""
    timestamp: str
    severity: str
    log_name: str
    resource_type: str = ""
    resource_labels: Dict[str, str] = field(default_factory=list)
    insert_id: str = ""
    json_payload: Dict[str, Any] = field(default_factory=dict)
    text_payload: str = ""
    proto_payload: Dict[str, Any] = field(default_factory=dict)
    trace: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def principal_email(self) -> str:
        """Extracts principal email from proto_payload authenticationInfo if available."""
        if self.proto_payload and isinstance(self.proto_payload, dict):
            auth_info = self.proto_payload.get("authenticationInfo", {})
            if isinstance(auth_info, dict):
                return auth_info.get("principalEmail", "")
        return ""

    @property
    def method_name(self) -> str:
        """Extracts method name from proto_payload if available."""
        if self.proto_payload and isinstance(self.proto_payload, dict):
            return self.proto_payload.get("methodName", "")
        return ""


@dataclass
class GcpLogQueryResult(UniversalBatchMixin):
    """Batch of Google Cloud Logging entries returned from a query."""
    entries: List[GcpLogEntry] = field(default_factory=list)
    next_page_token: Optional[str] = None
    total_count: int = 0
    filter_applied: str = ""
    projects_queried: List[str] = field(default_factory=list)

    @property
    def items(self) -> List[GcpLogEntry]:
        return self.entries


@dataclass(frozen=True)
class MetricPoint:
    """Individual data point within a Google Cloud Monitoring time series."""
    start_time: str
    end_time: str
    value: Any  # int, float, str, bool, or dict for distribution


@dataclass
class TimeSeriesData:
    """A single time series stream returned from Google Cloud Monitoring."""
    metric_type: str
    metric_labels: Dict[str, str] = field(default_factory=dict)
    resource_type: str = ""
    resource_labels: Dict[str, str] = field(default_factory=dict)
    metric_kind: str = "GAUGE"  # GAUGE, DELTA, CUMULATIVE
    value_type: str = "INT64"   # INT64, DOUBLE, BOOL, STRING, DISTRIBUTION
    points: List[MetricPoint] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class GcpMonitoringQueryResult(UniversalBatchMixin):
    """Batch of Google Cloud Monitoring time series streams."""
    time_series: List[TimeSeriesData] = field(default_factory=list)
    next_page_token: Optional[str] = None
    total_series: int = 0
    filter_applied: str = ""
    time_interval: str = ""
    projects_queried: List[str] = field(default_factory=list)

    @property
    def items(self) -> List[TimeSeriesData]:
        return self.time_series


@dataclass
class IngestionMetricPoint:
    """One aligned Cloud Monitoring point: [start, end) interval and its value."""
    start: str
    end: str
    value: Any  # int for INT64 DELTA metrics, float for DOUBLE

    def to_dict(self) -> Dict[str, Any]:
        return {"start": self.start, "end": self.end, "value": self.value}


@dataclass
class LogTypeIngestionSeries:
    """Aligned points for one log type (``"ALL"`` when not grouped), sorted by start time."""
    log_type: str
    points: List[IngestionMetricPoint] = field(default_factory=list)

    @property
    def total(self) -> float:
        return sum(p.value for p in self.points if isinstance(p.value, (int, float)))

    def to_dict(self) -> Dict[str, Any]:
        return {"log_type": self.log_type, "total": self.total, "points": [p.to_dict() for p in self.points]}


@dataclass
class ChronicleIngestionMetricsResult(UniversalBatchMixin):
    """Chronicle ingestion metric time series per log type with call provenance.

    ``time_series`` / ``total_series`` keep the raw normalized Cloud Monitoring
    streams for consumers written against ``GcpMonitoringQueryResult``.
    """
    metric_type: str
    filter_applied: str
    project_id: str
    start_time: str
    end_time: str
    alignment_period: str
    per_series_aligner: str
    cross_series_reducer: Optional[str] = None
    group_by_fields: List[str] = field(default_factory=list)
    called_at: str = ""
    call_duration_s: float = 0.0
    pages_fetched: int = 0
    series: List[LogTypeIngestionSeries] = field(default_factory=list)
    time_series: List[TimeSeriesData] = field(default_factory=list)

    @property
    def total_series(self) -> int:
        return len(self.time_series)

    @property
    def items(self) -> List[LogTypeIngestionSeries]:
        return self.series

    def to_dict(self) -> Dict[str, Any]:
        return {
            "metric_type": self.metric_type,
            "filter_applied": self.filter_applied,
            "project_id": self.project_id,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "alignment_period": self.alignment_period,
            "per_series_aligner": self.per_series_aligner,
            "cross_series_reducer": self.cross_series_reducer,
            "group_by_fields": list(self.group_by_fields),
            "called_at": self.called_at,
            "call_duration_s": self.call_duration_s,
            "pages_fetched": self.pages_fetched,
            "series": [s.to_dict() for s in self.series],
        }


@dataclass
class CloudStatusLocation:
    """A geographic location or multi-region affected by a cloud incident."""
    id: str
    title: str

    def to_dict(self) -> Dict[str, Any]:
        return {"id": self.id, "title": self.title}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> CloudStatusLocation:
        return cls(
            id=str(data.get("id", "")),
            title=str(data.get("title", "")),
        )


@dataclass
class CloudStatusUpdate:
    """A chronological update message within a Google Cloud status incident."""
    created: str
    modified: str
    when: str
    text: str
    status: str
    affected_locations: List[CloudStatusLocation] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "created": self.created,
            "modified": self.modified,
            "when": self.when,
            "text": self.text,
            "status": self.status,
            "affected_locations": [loc.to_dict() for loc in self.affected_locations],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> CloudStatusUpdate:
        locs = [
            CloudStatusLocation.from_dict(l) if isinstance(l, dict) else CloudStatusLocation(id=str(l), title=str(l))
            for l in data.get("affected_locations", [])
        ]
        return cls(
            created=str(data.get("created", "")),
            modified=str(data.get("modified", "")),
            when=str(data.get("when", "")),
            text=str(data.get("text", "")),
            status=str(data.get("status", "")),
            affected_locations=locs,
        )


@dataclass
class CloudStatusIncident:
    """An incident published on status.cloud.google.com/security/incidents.json."""
    id: str
    number: str = ""
    begin: str = ""
    end: Optional[str] = None
    created: str = ""
    modified: str = ""
    external_desc: str = ""
    status_impact: str = "SERVICE_INFORMATION"
    severity: str = "medium"
    service_key: str = "FHwvkSZ6RzzDYAvDZXMM"
    service_name: str = "Google SecOps"
    affected_products: List[Dict[str, str]] = field(default_factory=list)
    currently_affected_locations: List[CloudStatusLocation] = field(default_factory=list)
    previously_affected_locations: List[CloudStatusLocation] = field(default_factory=list)
    updates: List[CloudStatusUpdate] = field(default_factory=list)
    most_recent_update: Optional[CloudStatusUpdate] = None
    uri: str = ""

    @property
    def is_active(self) -> bool:
        """Determines if the incident is currently ongoing."""
        return not bool(self.end) and self.status_impact != "AVAILABLE"

    @property
    def public_url(self) -> str:
        """Fully-qualified URL to the incident dashboard page."""
        clean_uri = self.uri.lstrip("/")
        return f"https://status.cloud.google.com/security/{clean_uri}" if clean_uri else f"https://status.cloud.google.com/security/incidents/{self.id}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "number": self.number,
            "begin": self.begin,
            "end": self.end,
            "created": self.created,
            "modified": self.modified,
            "external_desc": self.external_desc,
            "status_impact": self.status_impact,
            "severity": self.severity,
            "service_key": self.service_key,
            "service_name": self.service_name,
            "affected_products": self.affected_products,
            "currently_affected_locations": [loc.to_dict() for loc in self.currently_affected_locations],
            "previously_affected_locations": [loc.to_dict() for loc in self.previously_affected_locations],
            "updates": [u.to_dict() for u in self.updates],
            "most_recent_update": self.most_recent_update.to_dict() if self.most_recent_update else None,
            "uri": self.uri,
            "is_active": self.is_active,
            "public_url": self.public_url,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> CloudStatusIncident:
        curr_locs = [
            CloudStatusLocation.from_dict(l) if isinstance(l, dict) else CloudStatusLocation(id=str(l), title=str(l))
            for l in data.get("currently_affected_locations", [])
        ]
        prev_locs = [
            CloudStatusLocation.from_dict(l) if isinstance(l, dict) else CloudStatusLocation(id=str(l), title=str(l))
            for l in data.get("previously_affected_locations", [])
        ]
        upds = [
            CloudStatusUpdate.from_dict(u) if isinstance(u, dict) else u
            for u in data.get("updates", [])
        ]
        mru = None
        if data.get("most_recent_update") and isinstance(data["most_recent_update"], dict):
            mru = CloudStatusUpdate.from_dict(data["most_recent_update"])
        elif upds:
            mru = upds[-1]

        return cls(
            id=str(data.get("id", "")),
            number=str(data.get("number", "")),
            begin=str(data.get("begin", "")),
            end=data.get("end"),
            created=str(data.get("created", "")),
            modified=str(data.get("modified", "")),
            external_desc=str(data.get("external_desc", "")),
            status_impact=str(data.get("status_impact", "SERVICE_INFORMATION")),
            severity=str(data.get("severity", "medium")),
            service_key=str(data.get("service_key", "FHwvkSZ6RzzDYAvDZXMM")),
            service_name=str(data.get("service_name", "Google SecOps")),
            affected_products=list(data.get("affected_products", [])),
            currently_affected_locations=curr_locs,
            previously_affected_locations=prev_locs,
            updates=upds,
            most_recent_update=mru,
            uri=str(data.get("uri", "")),
        )


@dataclass
class CloudStatusReport:
    """Holistic status report of Google SecOps platform health and external incidents."""
    as_of: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    total_incidents: int = 0
    active_incidents: List[CloudStatusIncident] = field(default_factory=list)
    recent_resolved: List[CloudStatusIncident] = field(default_factory=list)
    status_summary: str = "All Google SecOps systems operational."
    overall_health: str = "HEALTHY"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "as_of": self.as_of,
            "total_incidents": self.total_incidents,
            "active_incidents": [inc.to_dict() for inc in self.active_incidents],
            "recent_resolved": [inc.to_dict() for inc in self.recent_resolved],
            "status_summary": self.status_summary,
            "overall_health": self.overall_health,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> CloudStatusReport:
        return cls(
            as_of=data.get("as_of", datetime.now(timezone.utc).isoformat()),
            total_incidents=int(data.get("total_incidents", 0)),
            active_incidents=[CloudStatusIncident.from_dict(i) for i in data.get("active_incidents", [])],
            recent_resolved=[CloudStatusIncident.from_dict(i) for i in data.get("recent_resolved", [])],
            status_summary=str(data.get("status_summary", "")),
            overall_health=str(data.get("overall_health", "HEALTHY")),
        )
