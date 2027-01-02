"""Engine mixin: Cloud logging/monitoring/status and operational briefings."""

from typing import Any, Dict, List, Optional


from secops_engine_sdk.engine.domain import (
    GcpLogQueryResult,
    ChronicleIngestionMetricsResult,
    GcpMonitoringQueryResult,
    CloudStatusIncident,
    CloudStatusReport,
)
from secops_engine_sdk.engine.workflows.gcp_logging_query import GcpLoggingQueryWorkflow
from secops_engine_sdk.engine.workflows.gcp_monitoring_query import GcpMonitoringQueryWorkflow
from secops_engine_sdk.engine.domain import (
    ShiftBriefing,
    KnowledgeSnapshot,
)
from secops_engine_sdk.engine.workflows.briefing_aggregation import (
    compute_shift_delta,
    compute_knowledge_snapshot,
)
from secops_engine_sdk.engine.domain.soc_metrics import SocMetrics
from secops_engine_sdk.engine.facade._base import capability
from secops_engine_sdk.engine.workflows.soc_metrics import SocMetricsWorkflow


class OperationsMixin:
    """Cloud logging/monitoring/status and operational briefings."""

    _WORKFLOWS = {
        "_query_cloud_logging_wf": lambda e: GcpLoggingQueryWorkflow(e.adapter),
        "_query_cloud_monitoring_wf": lambda e: GcpMonitoringQueryWorkflow(e.adapter),
        "_soc_metrics_wf": lambda e: SocMetricsWorkflow(
            e.adapter, list_open_cases=lambda: e.list_cases(status="OPENED", max_results=10000)),
    }

    @capability(
        capability_id="soc.metrics",
        name="SOC MTTx Metrics",
        description="SOC KPIs for cases created in the last N days (default 7, up to 90): MTTD, MTTA, MTTC, MTTR and ingestion latency (median, p90, mean, completion rate), split by priority, with outcome mix, signal-to-noise per rule, automation rate, closure mix, reopens, SLA breaches, open workload per assignee or role queue, and the built-in SOAR MTTA/MTTR for reference. Definitions (first action, containment and resolved stages, outcome tags) are configurable and checked against the tenant's stages and tags. Filters: environment, priority, outcome, rule. end_time (ISO 8601) ends the window for calendar-week reports; later actions on those cases still count.",
        category="operational_intelligence",
        mcp_tool_name="get_soc_metrics",
        composed=False,
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/operational_intelligence/soc_metrics",
    )
    def get_soc_metrics(self, days: int = 7, definitions: Optional[Dict[str, Any]] = None,
                        environments: Optional[List[str]] = None, priorities: Optional[List[str]] = None,
                        outcomes: Optional[List[str]] = None, rules: Optional[List[str]] = None,
                        include_cases: bool = False, include_workload: bool = True,
                        end_time: Optional[str] = None) -> SocMetrics:
        """MTTx KPIs and SOC context for cases created in the last ``days`` days.

        ``definitions`` overrides the defaults (see ``MttxDefinitions``), for example
        ``{"contained_stages": ["Contain"], "outcome_tags": {"Triage Agent:TRUE_POSITIVE":
        "TRUE_POSITIVE", "Triage Agent:FALSE_POSITIVE": "FALSE_POSITIVE"}}``. Stages and tags
        that don't exist in the tenant are reported in ``warnings``, never silently ignored.
        Median and p90 are the headline figures: replayed or late data skews the mean.
        ``include_cases`` adds per-case timings (can be thousands of rows).
        ``end_time`` (ISO 8601, default now) ends the window, for calendar weeks: cases created
        in ``[end_time - days, end_time)`` are measured, with their actions counted up to now.
        """
        return self._soc_metrics_wf.execute(days=days, definitions=definitions, environments=environments,
                                            priorities=priorities, outcomes=outcomes, rules=rules,
                                            include_cases=include_cases, include_workload=include_workload,
                                            end_time=end_time)

    @capability(
        capability_id="gcp_logging.search",
        name="Search GCP Cloud Logging for SecOps",
        description="Queries Google Cloud Logging for SecOps audit, error, parser, and forwarder telemetry via ADC.",
        category="gcp_logging",
        mcp_tool_name="query_gcp_cloud_logging",
        composed=False,
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/gcp_logging/search",
    )
    def query_cloud_logging(
        self,
        filter_str: str,
        project_ids: Optional[List[str]] = None,
        page_size: int = 50,
        page_token: Optional[str] = None,
        order_by: str = "timestamp desc",
    ) -> GcpLogQueryResult:
        """Queries Google Cloud Logging API for SecOps events, errors, and audit logs."""
        return self._query_cloud_logging_wf.execute(
            filter_str=filter_str,
            project_ids=project_ids,
            page_size=page_size,
            page_token=page_token,
            order_by=order_by,
        )

    def query_secops_errors(
        self,
        hours: int = 24,
        component: Optional[str] = None,
        page_size: int = 50,
    ) -> GcpLogQueryResult:
        """Queries Google Cloud Logging for SecOps operational errors."""
        return self._query_cloud_logging_wf.query_secops_errors(
            hours=hours, component=component, page_size=page_size
        )

    def query_secops_audit_logs(
        self,
        hours: int = 24,
        human_only: Optional[bool] = None,
        page_size: int = 50,
    ) -> GcpLogQueryResult:
        """Queries Google Cloud Logging for SecOps Cloud Audit activity logs."""
        return self._query_cloud_logging_wf.query_secops_audit_logs(
            hours=hours, human_only=human_only, page_size=page_size
        )

    @capability(
        capability_id="gcp_monitoring.time_series",
        name="Query GCP Cloud Monitoring Metrics for SecOps",
        description="Queries Google Cloud Monitoring time series for Chronicle ingestion, normalizer, agent, and API metrics.",
        category="gcp_monitoring",
        mcp_tool_name="query_gcp_cloud_metrics",
        composed=False,
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/gcp_monitoring/time_series",
    )
    def query_cloud_monitoring(
        self,
        filter_str: str,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        hours: int = 24,
        project_id: Optional[str] = None,
        alignment_period: Optional[str] = None,
        per_series_aligner: Optional[str] = None,
        cross_series_reducer: Optional[str] = None,
        group_by_fields: Optional[List[str]] = None,
        page_size: int = 50,
        page_token: Optional[str] = None,
    ) -> GcpMonitoringQueryResult:
        """Queries Google Cloud Monitoring time series for SecOps and Chronicle metrics."""
        return self._query_cloud_monitoring_wf.execute(
            filter_str=filter_str,
            start_time=start_time,
            end_time=end_time,
            hours=hours,
            project_id=project_id,
            alignment_period=alignment_period,
            per_series_aligner=per_series_aligner,
            cross_series_reducer=cross_series_reducer,
            group_by_fields=group_by_fields,
            page_size=page_size,
            page_token=page_token,
        )

    def get_chronicle_ingestion_metrics(
        self,
        metric: str = "ingestion/log/record_count",
        lookback_hours: int = 24,
        log_types: Optional[List[str]] = None,
        group_by_log_type: bool = True,
        alignment_period_s: int = 3600,
        project_id: Optional[str] = None,
        hours: Optional[int] = None,
        log_type: Optional[str] = None,
    ) -> ChronicleIngestionMetricsResult:
        """Queries one Chronicle ingestion metric from Cloud Monitoring, per log type.

        Args:
            metric: One of ``ingestion/log/record_count`` (default),
                ``ingestion/log/bytes_count``, ``normalizer/log/record_count``.
            lookback_hours: Window ending now.
            log_types: Optional filter on ``resource.label.log_type``.
            group_by_log_type: REDUCE_SUM grouped by log type (True) or one
                ``"ALL"`` series (False).
            alignment_period_s: ALIGN_SUM alignment period in seconds (default 3600).
            project_id: Cloud project hosting the Chronicle metrics (default: adapter project).
            hours: Backward-compatible alias for ``lookback_hours``.
            log_type: Backward-compatible alias for ``log_types=[log_type]``.
        """
        if hours is not None:
            lookback_hours = hours
        if log_type:
            log_types = list(log_types or []) + [log_type]
        return self._query_cloud_monitoring_wf.query_chronicle_ingestion_series(
            metric=metric,
            lookback_hours=lookback_hours,
            log_types=log_types,
            group_by_log_type=group_by_log_type,
            alignment_period_s=alignment_period_s,
            project_id=project_id,
        )

    def get_chronicle_normalizer_metrics(
        self,
        hours: int = 24,
        log_type: Optional[str] = None,
        alignment_period: str = "3600s",
        per_series_aligner: str = "ALIGN_SUM",
        project_id: Optional[str] = None,
        group_by_log_type: bool = False,
    ) -> GcpMonitoringQueryResult:
        """Chronicle normalizer (parser) outcomes: record counts per state (parsed, dropped,
        failed_parsing), optionally split per log type."""
        return self._query_cloud_monitoring_wf.query_chronicle_normalizer_metrics(
            hours=hours,
            log_type=log_type,
            alignment_period=alignment_period,
            per_series_aligner=per_series_aligner,
            project_id=project_id,
            group_by_log_type=group_by_log_type,
        )

    def get_chronicle_api_metrics(
        self,
        hours: int = 24,
        alignment_period: str = "3600s",
        project_id: Optional[str] = None,
        as_counts: bool = False,
        group_by_response_class: bool = False,
    ) -> GcpMonitoringQueryResult:
        """SecOps API requests: per-second rates by default, request counts per alignment
        period with ``as_counts=True``; ``group_by_response_class`` splits 2xx/4xx/5xx."""
        return self._query_cloud_monitoring_wf.query_chronicle_api_metrics(
            hours=hours,
            alignment_period=alignment_period,
            per_series_aligner="ALIGN_SUM" if as_counts else "ALIGN_RATE",
            project_id=project_id,
            group_by_response_class=group_by_response_class,
        )

    def get_chronicle_agent_metrics(
        self,
        metric: str = "agent/process_uptime",
        hours: int = 24,
        alignment_period: str = "300s",
        group_by_collector: bool = True,
        project_id: Optional[str] = None,
    ) -> GcpMonitoringQueryResult:
        """One collector agent metric (Bindplane / SecOps agent) from Cloud Monitoring, per
        collector: uptime, memory, CPU, exporter queue, accepted or refused spans."""
        return self._query_cloud_monitoring_wf.query_chronicle_agent_metrics(
            hours=hours,
            alignment_period=alignment_period,
            project_id=project_id,
            metric=metric,
            group_by_collector=group_by_collector,
        )

    @capability(
        capability_id="soc.briefing.shift_handover",
        name="Generate Shift Handover Briefing",
        description="Deterministically aggregates work queue deltas, resolved issues, active agent leases, applied changes, and verified healthy baselines into a shift briefing.",
        category="operational_intelligence",
        mcp_tool_name="generate_shift_briefing",
        composed=False,
        kind="query",
        cardinality="single",
        evidence_path="evidence/operational_intelligence/shift_briefing",
    )
    def generate_shift_briefing(
        self, shift_hours: int = 8, shift_name: Optional[str] = None
    ) -> ShiftBriefing:
        """Deterministically aggregates operational deltas and issues into a structured ShiftBriefing."""
        from datetime import datetime, timedelta, timezone
        now = datetime.now(timezone.utc)
        start = now - timedelta(hours=shift_hours)
        return compute_shift_delta(
            start_time=start,
            end_time=now,
            shift_name=shift_name,
        )

    @capability(
        capability_id="soc.briefing.posture_snapshot",
        name="Generate SOC Knowledge & Posture Snapshot",
        description="Compiles complete tenant operational posture, subsystem health indicators, assertion freshness distributions, and surfaced Knowledge Gaps.",
        category="operational_intelligence",
        mcp_tool_name="generate_posture_snapshot",
        composed=False,
        kind="query",
        cardinality="single",
        evidence_path="evidence/operational_intelligence/posture_snapshot",
    )
    def generate_posture_snapshot(self) -> KnowledgeSnapshot:
        """Deterministically compiles the current SOC Knowledge & Posture Snapshot."""
        return compute_knowledge_snapshot()

    @capability(
        capability_id="soc.briefing.entity_dossier",
        name="Get Composite Entity Dossier",
        description="Synthesizes cross-agent factual assertions, health statuses, linked issues, and knowledge gaps for a specific operational entity.",
        category="operational_intelligence",
        mcp_tool_name="get_composite_entity_dossier",
        composed=False,
        kind="query",
        cardinality="single",
        evidence_path="evidence/operational_intelligence/entity_dossier",
    )
    def get_composite_entity_dossier(
        self, subject_type: str, subject_id: str
    ) -> Dict[str, Any]:
        """Synthesizes cross-agent observations, status, and knowledge gaps for an entity."""
        from secops_engine_sdk.engine.ports import resolve_knowledge_store

        store = resolve_knowledge_store(required=True)
        return store.get_composite_entity(subject_type, subject_id)

    @capability(
        capability_id="gcp_status.incidents.query",
        name="Query Google Cloud SecOps Service Status Incidents",
        description="Queries Google Cloud Security Status feed for active and historical disruptions, maintenance, and outages affecting Google SecOps.",
        category="gcp_status",
        mcp_tool_name="query_cloud_status_incidents",
        composed=False,
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/gcp_status/incidents",
    )
    def query_cloud_status_incidents(
        self,
        service_name: Optional[str] = "Google SecOps",
        only_active: bool = False,
        region: Optional[str] = None,
        lookback_days: int = 30,
    ) -> List[CloudStatusIncident]:
        """Queries Google Cloud Security Status feed for service incidents."""
        from secops_engine_sdk.engine.workflows.cloud_status import fetch_security_incidents
        return fetch_security_incidents(
            service_name=service_name,
            only_active=only_active,
            region=region,
            lookback_days=lookback_days,
        )

    @capability(
        capability_id="gcp_status.report.audit",
        name="Audit Google Cloud SecOps Platform Health",
        description="Audits overall Google SecOps service health, active incidents, recent resolutions, and regional impact from Google Cloud Status.",
        category="gcp_status",
        mcp_tool_name="audit_cloud_service_status",
        composed=False,
        kind="query",
        cardinality="single",
        evidence_path="evidence/gcp_status/report",
    )
    def audit_cloud_service_status(
        self,
        service_name: str = "Google SecOps",
        region: Optional[str] = None,
        lookback_days: int = 14,
    ) -> CloudStatusReport:
        """Audits overall Google SecOps platform health and external incidents."""
        from secops_engine_sdk.engine.workflows.cloud_status import audit_cloud_service_status
        return audit_cloud_service_status(
            service_name=service_name,
            region=region,
            lookback_days=lookback_days,
        )

    def correlate_cloud_incident(
        self,
        incident_id: str,
    ) -> Dict[str, Any]:
        """Correlates an external Google Cloud status incident with tenant telemetry and forwarder latency."""
        from secops_engine_sdk.engine.workflows.cloud_status import correlate_incident_with_telemetry
        return correlate_incident_with_telemetry(
            incident_id=incident_id,
            engine=self,
        )
