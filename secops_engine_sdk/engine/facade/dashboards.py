"""Engine mixin: Native dashboards, charts, queries, health."""

from typing import Any, Callable, Dict, List, Optional


from secops_engine_sdk.engine.domain import (
    DashboardBatch,
    DashboardDetail,
    DashboardHealthCheckResult,
    DashboardHealthReport,
    DashboardQueryResult,
    DashboardSearchQuery,
    DashboardSummary,
    ValidationResult,
)
from secops_engine_sdk.engine.workflows.dashboards import (
    run_dashboard_health_check,
    AddDashboardChartWorkflow,
    CreateDashboardWorkflow,
    DeleteDashboardWorkflow,
    DuplicateDashboardWorkflow,
    ExecuteDashboardQueryWorkflow,
    GetDashboardDetailWorkflow,
    RemoveDashboardChartWorkflow,
    SearchDashboardsWorkflow,
    UpdateDashboardChartWorkflow,
    UpdateDashboardWorkflow,
    ValidateDashboardQueryWorkflow,
)
from secops_engine_sdk.engine.workflows.dashboard_health import AuditDashboardHealthWorkflow
from secops_engine_sdk.engine.facade._base import capability


class DashboardsMixin:
    """Native dashboards, charts, queries, health."""

    _WORKFLOWS = {
        "_search_dashboards_wf": lambda e: SearchDashboardsWorkflow(e.adapter),
        "_get_dashboard_wf": lambda e: GetDashboardDetailWorkflow(e.adapter),
        "_create_dashboard_wf": lambda e: CreateDashboardWorkflow(e.adapter),
        "_update_dashboard_wf": lambda e: UpdateDashboardWorkflow(e.adapter),
        "_delete_dashboard_wf": lambda e: DeleteDashboardWorkflow(e.adapter),
        "_duplicate_dashboard_wf": lambda e: DuplicateDashboardWorkflow(e.adapter),
        "_add_dashboard_chart_wf": lambda e: AddDashboardChartWorkflow(e.adapter),
        "_update_dashboard_chart_wf": lambda e: UpdateDashboardChartWorkflow(e.adapter),
        "_remove_dashboard_chart_wf": lambda e: RemoveDashboardChartWorkflow(e.adapter),
        "_execute_dashboard_query_wf": lambda e: ExecuteDashboardQueryWorkflow(e.adapter),
        "_validate_dashboard_query_wf": lambda e: ValidateDashboardQueryWorkflow(e.adapter),
        "_audit_dashboard_health_wf": lambda e: AuditDashboardHealthWorkflow(e.adapter),
    }

    @capability(
        capability_id="dashboard.search",
        name="Google SecOps Native Dashboards Discovery",
        description="Searches, lists, and filters native dashboards configured in Google SecOps.",
        category="dashboard",
        mcp_tool_name="search_dashboards",
        composed=False,
        evidence_path="evidence/dashboard/search",
    )
    def search_dashboards(
        self,
        query: Optional[str] = None,
        dashboard_type: Optional[str] = None,
        limit: int = 50,
    ) -> DashboardBatch:
        """Discovers and filters native dashboards."""
        q = DashboardSearchQuery(query=query, dashboard_type=dashboard_type, limit=limit)
        return self._search_dashboards_wf.execute(q)

    @capability(
        capability_id="dashboard.get",
        name="Google SecOps Dashboard Deep Inspection",
        description="Retrieves complete composite dashboard graph with layout, batch-resolved charts, and queries.",
        category="dashboard",
        mcp_tool_name="get_dashboard",
        composed=True,
        agent={"tenant_read_only": True},
        evidence_path="evidence/dashboard/get",
    )
    def get_dashboard(
        self,
        identifier_or_title: str,
        include_queries: bool = True,
    ) -> DashboardDetail:
        """Retrieves complete composite dashboard graph with charts and queries."""
        return self._get_dashboard_wf.execute(identifier_or_title, include_queries=include_queries)

    @capability(
        capability_id="dashboard.create",
        name="Create Google SecOps Native Dashboard",
        description="Creates a new Native Dashboard in Google SecOps.",
        category="dashboard",
        mcp_tool_name="create_dashboard",
        composed=False,
        side_effects=["create_dashboard"],
        evidence_path="evidence/dashboard/create",
    )
    def create_dashboard(
        self,
        display_name: str,
        description: Optional[str] = None,
        dashboard_type: str = "CUSTOM",
        filters: Optional[List[Dict[str, Any]]] = None,
        charts: Optional[List[Dict[str, Any]]] = None,
    ) -> DashboardSummary:
        """Creates a new Native Dashboard in Google SecOps."""
        return self._create_dashboard_wf.execute(
            display_name=display_name,
            description=description,
            dashboard_type=dashboard_type,
            filters=filters,
            charts=charts,
        )

    @capability(
        capability_id="dashboard.update",
        name="Update Google SecOps Native Dashboard",
        description="Updates an existing Native Dashboard's display name, description, filters, or chart layouts.",
        category="dashboard",
        mcp_tool_name="update_dashboard",
        composed=False,
        side_effects=["write_dashboard"],
        evidence_path="evidence/dashboard/update",
    )
    def update_dashboard(
        self,
        dashboard_id: str,
        display_name: Optional[str] = None,
        description: Optional[str] = None,
        filters: Optional[List[Dict[str, Any]]] = None,
        charts: Optional[List[Dict[str, Any]]] = None,
        update_mask: Optional[str] = None,
    ) -> DashboardSummary:
        """Updates an existing Native Dashboard's display name, description, filters, or chart layouts."""
        return self._update_dashboard_wf.execute(
            dashboard_id=dashboard_id,
            display_name=display_name,
            description=description,
            filters=filters,
            charts=charts,
            update_mask=update_mask,
        )

    @capability(
        capability_id="dashboard.delete",
        name="Delete Google SecOps Native Dashboard",
        description="Deletes a Native Dashboard by ID.",
        category="dashboard",
        mcp_tool_name="delete_dashboard",
        composed=False,
        side_effects=["delete_dashboard"],
        evidence_path="evidence/dashboard/delete",
    )
    def delete_dashboard(self, dashboard_id: str) -> Dict[str, Any]:
        """Deletes a Native Dashboard by ID."""
        return self._delete_dashboard_wf.execute(dashboard_id=dashboard_id)

    @capability(
        capability_id="dashboard.duplicate",
        name="Duplicate Google SecOps Native Dashboard",
        description="Duplicates an existing Native Dashboard under a new display name.",
        category="dashboard",
        mcp_tool_name="duplicate_dashboard",
        composed=False,
        side_effects=["create_dashboard"],
        evidence_path="evidence/dashboard/duplicate",
    )
    def duplicate_dashboard(
        self,
        dashboard_id: str,
        display_name: str,
        description: Optional[str] = None,
        dashboard_type: str = "CUSTOM",
    ) -> DashboardSummary:
        """Duplicates an existing Native Dashboard under a new display name."""
        return self._duplicate_dashboard_wf.execute(
            dashboard_id=dashboard_id,
            display_name=display_name,
            description=description,
            dashboard_type=dashboard_type,
        )

    @capability(
        capability_id="dashboard.chart.add",
        name="Add Chart to Google SecOps Native Dashboard",
        description="Adds a chart widget (visualization, markdown, or button) and optional query to a Native Dashboard.",
        category="dashboard",
        mcp_tool_name="add_dashboard_chart",
        composed=False,
        side_effects=["write_dashboard"],
        evidence_path="evidence/dashboard/chart_add",
    )
    def add_dashboard_chart(
        self,
        dashboard_id: str,
        display_name: str,
        query: Optional[str] = None,
        description: Optional[str] = None,
        tile_type: str = "TILE_TYPE_VISUALIZATION",
        visualization: Optional[Dict[str, Any]] = None,
        data_sources: Optional[List[str]] = None,
        time_unit: str = "DAY",
        time_value: str = "1",
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        span_x: int = 6,
        span_y: int = 4,
        start_x: int = 0,
        start_y: int = 0,
        drill_down_config: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Adds a chart widget (visualization, markdown, or button) and optional query to a Native Dashboard."""
        return self._add_dashboard_chart_wf.execute(
            dashboard_id=dashboard_id,
            display_name=display_name,
            query=query,
            description=description,
            tile_type=tile_type,
            visualization=visualization,
            data_sources=data_sources,
            time_unit=time_unit,
            time_value=time_value,
            start_time=start_time,
            end_time=end_time,
            span_x=span_x,
            span_y=span_y,
            start_x=start_x,
            start_y=start_y,
            drill_down_config=drill_down_config,
        )

    @capability(
        capability_id="dashboard.chart.update",
        name="Update Chart/Query on Google SecOps Native Dashboard",
        description="Updates an existing DashboardChart and/or its associated DashboardQuery.",
        category="dashboard",
        mcp_tool_name="update_dashboard_chart",
        composed=False,
        side_effects=["write_dashboard"],
        evidence_path="evidence/dashboard/chart_update",
    )
    def update_dashboard_chart(
        self,
        chart_id: str,
        display_name: Optional[str] = None,
        description: Optional[str] = None,
        visualization: Optional[Dict[str, Any]] = None,
        data_sources: Optional[List[str]] = None,
        drill_down_config: Optional[Dict[str, Any]] = None,
        query_id: Optional[str] = None,
        query: Optional[str] = None,
        time_unit: Optional[str] = None,
        time_value: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Updates an existing DashboardChart and/or its associated DashboardQuery."""
        return self._update_dashboard_chart_wf.execute(
            chart_id=chart_id,
            display_name=display_name,
            description=description,
            visualization=visualization,
            data_sources=data_sources,
            drill_down_config=drill_down_config,
            query_id=query_id,
            query=query,
            time_unit=time_unit,
            time_value=time_value,
            start_time=start_time,
            end_time=end_time,
        )

    @capability(
        capability_id="dashboard.chart.remove",
        name="Remove Chart from Google SecOps Native Dashboard",
        description="Removes a chart from a Native Dashboard.",
        category="dashboard",
        mcp_tool_name="remove_dashboard_chart",
        composed=False,
        side_effects=["write_dashboard"],
        evidence_path="evidence/dashboard/chart_remove",
    )
    def remove_dashboard_chart(self, dashboard_id: str, chart_id: str) -> Dict[str, Any]:
        """Removes a chart from a Native Dashboard."""
        return self._remove_dashboard_chart_wf.execute(dashboard_id=dashboard_id, chart_id=chart_id)

    @capability(
        capability_id="dashboard.execute_query",
        name="Google SecOps Dashboard Query Execution",
        description="Executes a dashboard widget query against live telemetry and transforms columnar results into tabular records.",
        category="dashboard",
        mcp_tool_name="execute_dashboard_query",
        composed=False,
        evidence_path="evidence/dashboard/execute_query",
    )
    def execute_dashboard_query(
        self,
        query_name_or_id: Optional[str] = None,
        query_text: Optional[str] = None,
        filters: Optional[List[Dict[str, Any]]] = None,
        use_previous_time_range: bool = False,
        query_source: str = "DASHBOARD",
        time_unit: str = "DAY",
        time_value: str = "1",
        dialect: str = "YL2",
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        clear_cache: Optional[bool] = None,
    ) -> DashboardQueryResult:
        """Executes a dashboard query (by resource ID or inline query expression) and normalizes columnar output into tabular rows."""
        return self._execute_dashboard_query_wf.execute(
            query_name_or_id=query_name_or_id,
            query_text=query_text,
            filters=filters,
            use_previous_time_range=use_previous_time_range,
            query_source=query_source,
            time_unit=time_unit,
            time_value=time_value,
            dialect=dialect,
            start_time=start_time,
            end_time=end_time,
            clear_cache=clear_cache,
        )

    @capability(
        capability_id="dashboard.validate_query",
        name="Google SecOps Dashboard Query Validation",
        description="Validates statistical / dashboard widget query syntax against the live Google SecOps query compiler.",
        category="dashboard",
        mcp_tool_name="validate_dashboard_query",
        composed=False,
        evidence_path="evidence/dashboard/validate_query",
    )
    def validate_dashboard_query(
        self,
        raw_query: str,
        dialect: str = "DIALECT_STATS",
    ) -> ValidationResult:
        """Validates statistical query syntax."""
        return self._validate_dashboard_query_wf.execute(raw_query=raw_query, dialect=dialect)

    @capability(
        capability_id="dashboard.health_check",
        name="Dashboard Health Check Execution",
        description="Executes comprehensive health check for a named dashboard by resolving configuration, executing all widget queries, and generating operational ingestion health summary.",
        category="dashboard",
        mcp_tool_name="run_dashboard_health_check",
        composed=True,
        uses=("dashboard.search", "dashboard.get", "dashboard.execute_query"),
        evidence_path="evidence/dashboard/health_check",
    )
    def run_dashboard_health_check(
        self,
        dashboard_name: str,
    ) -> DashboardHealthCheckResult:
        """Executes comprehensive health check for a named dashboard.
        
        Workflow retrieves dashboard configuration, executes all widget queries,
        and generates operational summary of ingestion health metrics.
        
        Args:
            dashboard_name: Display name of dashboard (e.g., "Data Ingestion and Health")
        
        Returns:
            DashboardHealthCheckResult containing dashboard_id, query_results, summary, and errors
        """
        return run_dashboard_health_check(
            adapter=self.adapter,
            dashboard_name=dashboard_name,
            project_id=None,  # Use adapter defaults
            customer_id=None,
            region=None,
        )

    @capability(
        capability_id="dashboard.audit_health",
        name="Audit Dashboard Health & Governance",
        description="Audits native dashboards for recent creations, modifications, broken widget queries, empty placeholders, and staleness.",
        category="dashboard",
        mcp_tool_name="audit_dashboard_health",
        composed=True,
        uses=("dashboard.search", "dashboard.get", "dashboard.validate_query"),
        evidence_path="evidence/dashboard/audit_health",
    )
    def audit_dashboard_health(
        self,
        lookback_days: int = 14,
        stale_days: int = 180,
        validate_queries: bool = True,
        max_deep_dashboards: int = 50,
    ) -> DashboardHealthReport:
        """Audits native dashboards for creations, modifications, broken widget queries, and staleness."""
        return self._audit_dashboard_health_wf.execute(
            lookback_days=lookback_days,
            stale_days=stale_days,
            validate_queries=validate_queries,
            max_deep_dashboards=max_deep_dashboards,
        )

    def sync_secops_homepage_dashboard(
        self,
        dashboard_name: str = "Google SecOps Homepage",
        dashboard_id: Optional[str] = None,
        status_lookback_days: int = 30,
        max_release_notes: int = 4,
        max_community_posts: int = 6,
        community_categories: Optional[Any] = None,
        include_tenant_health: bool = True,
        ai_executive_summary: Optional[str] = None,
        dashboard_title: Optional[str] = None,
        ai_summary_generator: Optional[Callable[[Dict[str, Any], Dict[str, Any]], Optional[str]]] = None,
    ) -> Dict[str, Any]:
        """Creates or updates the Google SecOps Homepage Native Dashboard with Markdown, KPI Visualization, and Button widgets from live status, release notes, community feeds, and tenant telemetry."""
        from secops_engine_sdk.engine.workflows.homepage_dashboard import SyncSecOpsHomepageDashboardWorkflow
        resolved_title = (dashboard_title or dashboard_name or "Google SecOps Homepage").strip()
        wf = SyncSecOpsHomepageDashboardWorkflow(adapter=self.adapter)
        return wf.execute(
            dashboard_title=resolved_title,
            dashboard_id=dashboard_id,
            status_lookback_days=status_lookback_days,
            max_release_notes=max_release_notes,
            max_community_posts=max_community_posts,
            community_categories=community_categories,
            include_tenant_health=include_tenant_health,
            ai_executive_summary=ai_executive_summary,
            ai_summary_generator=ai_summary_generator,
        )
