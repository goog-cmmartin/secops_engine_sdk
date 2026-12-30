"""Engine mixin: Parsers, feeds, ingestion labels and namespaces."""

from typing import Any, Dict, List, Optional, Set


from secops_engine_sdk.engine.domain import (
    FeedBatch,
    FeedDetail,
    FeedHealthReport,
    FeedLogTypeBatch,
    FeedSourceTypeBatch,
    LogTypeBatch,
    LogTypeSetting,
    ParserBatch,
    ParserDetail,
    ParserExtensionBatch,
    ParserExtensionDetail,
    ParserHealthReport,
    ParserRunResult,
    UnparsedLogsDiagnosticBatch,
    TimestampIntegrityReport,
)
from secops_engine_sdk.engine.workflows.feed import (
    GetFeedDetailWorkflow,
    ListFeedLogTypeSchemasWorkflow,
    ListFeedSourceTypeSchemasWorkflow,
    SearchFeedsWorkflow,
)
from secops_engine_sdk.engine.workflows.feed_health import AuditFeedHealthWorkflow
from secops_engine_sdk.engine.workflows.parser import (
    FindUnparsedLogsAndDiagnoseWorkflow,
    GetLogTypeSettingWorkflow,
    GetParserDetailWorkflow,
    GetParserExtensionDetailWorkflow,
    ListLogTypesWorkflow,
    RunParserWorkflow,
    SearchParserExtensionsWorkflow,
    SearchParsersWorkflow,
)
from secops_engine_sdk.engine.workflows.parser_health import AuditParserHealthWorkflow
from secops_engine_sdk.engine.workflows.timestamp_integrity import TimestampIntegrityWorkflow
from secops_engine_sdk.engine.workflows.rule_decay import (
    AuditUdmFieldPopulationWorkflow,
)
from secops_engine_sdk.engine.domain import (
    IngestionLabelMetric,
    NamespaceMetric,
    DataRbacLabelReference,
    NamespaceLabelAnalysisReport,
)
from secops_engine_sdk.engine.workflows.namespace_labels import (
    AnalyzeIngestionLabelsWorkflow,
    AnalyzeNamespacesWorkflow,
    AuditDataRbacAlignmentWorkflow,
    AnalyzeNamespaceLabelsCompositeWorkflow,
)
from secops_engine_sdk.engine.facade._base import capability


class IngestionMixin:
    """Parsers, feeds, ingestion labels and namespaces."""

    _WORKFLOWS = {
        "_timestamp_integrity_wf": lambda e: TimestampIntegrityWorkflow(e.adapter, getattr(e, "evidence_store", None)),
        "_search_feeds_wf": lambda e: SearchFeedsWorkflow(e.adapter),
        "_get_feed_wf": lambda e: GetFeedDetailWorkflow(e.adapter),
        "_audit_feed_health_wf": lambda e: AuditFeedHealthWorkflow(e.adapter),
        "_list_feed_source_types_wf": lambda e: ListFeedSourceTypeSchemasWorkflow(e.adapter),
        "_list_feed_log_types_wf": lambda e: ListFeedLogTypeSchemasWorkflow(e.adapter),
        "_list_log_types_wf": lambda e: ListLogTypesWorkflow(e.adapter),
        "_search_parsers_wf": lambda e: SearchParsersWorkflow(e.adapter),
        "_get_parser_wf": lambda e: GetParserDetailWorkflow(e.adapter),
        "_run_parser_wf": lambda e: RunParserWorkflow(e.adapter),
        "_diagnose_unparsed_wf": lambda e: FindUnparsedLogsAndDiagnoseWorkflow(e.adapter),
        "_search_parser_extensions_wf": lambda e: SearchParserExtensionsWorkflow(e.adapter),
        "_get_parser_extension_wf": lambda e: GetParserExtensionDetailWorkflow(e.adapter),
        "_get_log_type_setting_wf": lambda e: GetLogTypeSettingWorkflow(e.adapter),
        "_audit_parser_health_wf": lambda e: AuditParserHealthWorkflow(e.adapter),
        "_audit_udm_population_wf": lambda e: AuditUdmFieldPopulationWorkflow(e.adapter),
        "_analyze_ingestion_labels_wf": lambda e: AnalyzeIngestionLabelsWorkflow(e.adapter, store=e.evidence_store),
        "_analyze_namespaces_wf": lambda e: AnalyzeNamespacesWorkflow(e.adapter, store=e.evidence_store),
        "_audit_data_rbac_alignment_wf": lambda e: AuditDataRbacAlignmentWorkflow(e.adapter, store=e.evidence_store),
        "_analyze_namespace_labels_wf": lambda e: AnalyzeNamespaceLabelsCompositeWorkflow(e.adapter, store=e.evidence_store),
    }

    @capability(
        capability_id="feed.timestamp_integrity_audit",
        name="Ingestion Timestamp Integrity & Clock Skew Audit",
        description="Audits log sources for ingestion latency bottlenecks (Δt ≫ 0) and NTP clock skews (Δt < 0), classifies state progression, and synthesizes executive brief.",
        category="feed",
        mcp_tool_name="audit_timestamp_integrity",
        composed=True,
        uses=("dashboard.execute_query",),
        evidence_path="evidence/feed/timestamp_integrity",
    )
    def audit_timestamp_integrity(
        self,
        days: int = 7,
        clear_cache: bool = True,
        project_id: Optional[str] = None,
        persist: bool = True,
    ) -> TimestampIntegrityReport:
        """Audits log sources for ingestion latency bottlenecks and NTP clock skews.

        ``persist=False`` skips the Evidence Fabric write (read-only run). Writes
        only happen when the engine was constructed with an ``evidence_store``.
        """
        return self._timestamp_integrity_wf.execute(
            days=days,
            clear_cache=clear_cache,
            project_id=project_id,
            persist=persist,
        )

    @capability(
        capability_id="feed.get_timestamp_integrity",
        name="Get Latest Ingestion Timestamp Integrity Report",
        description="Retrieves latest stored timestamp integrity baseline and progression metrics from Evidence Fabric.",
        category="feed",
        mcp_tool_name="get_latest_timestamp_integrity",
        composed=False,
        kind="query",
        cardinality="single",
        evidence_path="evidence/feed/timestamp_integrity_latest",
    )
    def get_latest_timestamp_integrity(self) -> Optional[Dict[str, Any]]:
        """Retrieves the latest stored timestamp integrity report from Evidence Fabric (read-only).

        Returns None when no evidence store is wired or no report has been stored.
        """
        if not self.evidence_store:
            return None
        return self.evidence_store.get_latest_timestamp_integrity()

    @capability(
        capability_id="feed.search",
        name="Search Ingestion Feeds",
        description="Searches, lists, and filters push/pull ingestion feeds across source types and log types.",
        category="feed",
        mcp_tool_name="search_feeds",
        composed=False,
        evidence_path="evidence/feed/search",
    )
    def search_feeds(
        self,
        query: Optional[str] = None,
        feed_source_type: Optional[str] = None,
        log_type: Optional[str] = None,
        state: Optional[str] = None,
        limit: int = 50,
    ) -> FeedBatch:
        """Searches, lists, and filters push/pull ingestion feeds."""
        return self._search_feeds_wf.execute(
            query=query,
            feed_source_type=feed_source_type,
            log_type=log_type,
            state=state,
            limit=limit,
        )

    @capability(
        capability_id="feed.get",
        name="Feed Deep Inspection",
        description="Retrieves full configuration details and source parameters for an ingestion feed.",
        category="feed",
        mcp_tool_name="get_feed",
        composed=False,
        evidence_path="evidence/feed/get",
    )
    def get_feed(self, identifier_or_title: str) -> FeedDetail:
        """Retrieves complete configuration details for a specific ingestion feed."""
        return self._get_feed_wf.execute(identifier_or_title)

    @capability(
        capability_id="feed.audit_health",
        name="Audit Ingestion Feed Health",
        description="Audits and correlates ingestion feed states, Health Hub telemetry, and transport latency.",
        category="feed",
        mcp_tool_name="audit_feed_health",
        composed=True,
        uses=("feed.search", "dashboard.execute_query"),
        evidence_path="evidence/feed/audit_health",
    )
    def audit_feed_health(self, lookback_days: int = 7) -> FeedHealthReport:
        """Audits all configured ingestion feeds against Health Hub telemetry and decay indicators."""
        return self._audit_feed_health_wf.execute(lookback_days=lookback_days)

    @capability(
        capability_id="feed_schema.list_sources",
        name="List Feed Source Type Schemas",
        description="Lists all supported feed source types and collection mechanisms.",
        category="feed",
        mcp_tool_name="list_feed_source_type_schemas",
        composed=False,
        # Explicit: tenant configuration catalog (sized by tenant config, not event volume);
        # agents need the full list, so it is bounded rather than filter-gated.
        cardinality="bounded",
        evidence_path="evidence/feed/schemas/sources",
    )
    def list_feed_source_type_schemas(self, limit: int = 100) -> FeedSourceTypeBatch:
        """Lists all supported feed source types and metadata."""
        return self._list_feed_source_types_wf.execute(limit=limit)

    @capability(
        capability_id="feed_schema.list_log_types",
        name="List Feed Log Type Schemas",
        description="Lists log types supported by a specific feed source with lean payload handling.",
        category="feed",
        mcp_tool_name="list_feed_log_type_schemas",
        composed=False,
        evidence_path="evidence/feed/schemas/log_types",
    )
    def list_feed_log_type_schemas(
        self,
        feed_source_type: str,
        limit: int = 100,
        include_field_schemas: bool = False,
    ) -> FeedLogTypeBatch:
        """Lists log type schemas for a feed source type, with lean payload handling."""
        return self._list_feed_log_types_wf.execute(
            feed_source_type=feed_source_type,
            limit=limit,
            include_field_schemas=include_field_schemas,
        )

    # --------------------------------------------------------------------------
    # Milestone 5.11: SIEM Settings - Parsers, Log Types, Extensions & Settings
    # --------------------------------------------------------------------------

    @capability(
        capability_id="parser.log_types.list",
        name="List Supported Log Types",
        description="Discovers and filters supported ingestion log types cataloged in Google SecOps.",
        category="parser",
        mcp_tool_name="list_log_types",
        composed=False,
        evidence_path="evidence/parser/log_types",
    )
    def list_log_types(self, query: str = "", limit: int = 100) -> LogTypeBatch:
        """Discovers and filters supported ingestion log types."""
        return self._list_log_types_wf.execute(query=query, limit=limit)

    def get_log_type_display_name(self, log_type_id: str) -> Optional[str]:
        """Deterministically resolves an internal log_type ID (e.g. 'GCP_IDS', 'PAN_FIREWALL') to its official display name."""
        batch = self._list_log_types_wf.execute(query=log_type_id, limit=50)
        target = log_type_id.strip().upper()
        for lt in batch.log_types:
            if lt.id.upper() == target:
                return lt.display_name
        return None

    @capability(
        capability_id="parser.search",
        name="Search Ingestion Parsers",
        description="Discovers and filters parsers across log types with creator and state filters.",
        category="parser",
        mcp_tool_name="search_parsers",
        composed=False,
        evidence_path="evidence/parser/search",
    )
    def search_parsers(
        self,
        log_type: str = "-",
        creator: str = "ALL",
        state: str = "ALL",
        query: str = "",
        limit: int = 50,
    ) -> ParserBatch:
        """Discovers and filters parsers across log types."""
        return self._search_parsers_wf.execute(
            log_type=log_type,
            creator=creator,
            state=state,
            query=query,
            limit=limit,
        )

    @capability(
        capability_id="parser.get",
        name="Parser Deep Inspection",
        description="Retrieves complete parser metadata and decoded Logstash CBN filter code.",
        category="parser",
        mcp_tool_name="get_parser",
        composed=False,
        evidence_path="evidence/parser/get",
    )
    def get_parser(self, log_type: str, parser_id: Optional[str] = None) -> ParserDetail:
        """Retrieves full parser metadata and decodes CBN Logstash filter code."""
        return self._get_parser_wf.execute(log_type=log_type, parser_id=parser_id)

    @capability(
        capability_id="parser.run",
        name="Run Ingestion Parser",
        description="Executes a Logstash CBN parser configuration against a raw log string.",
        category="parser",
        mcp_tool_name="run_parser",
        composed=False,
        # Explicit: dry-run CBN parser evaluation over caller-supplied raw log bytes; side-effect free.
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/parser/run",
    )
    def run_parser(
        self,
        log_type: str,
        raw_log_text: str,
        parser_cbn: Optional[str] = None,
    ) -> ParserRunResult:
        """Executes a Logstash CBN parser configuration against a raw log string."""
        return self._run_parser_wf.execute(
            log_type=log_type,
            raw_log_text=raw_log_text,
            parser_cbn=parser_cbn,
        )

    @capability(
        capability_id="parser.diagnose_unparsed",
        name="Diagnose Unparsed Logs",
        description="Finds unparsed raw logs for a log type and runs them against the active parser to diagnose errors.",
        category="parser",
        mcp_tool_name="diagnose_unparsed_logs",
        composed=True,
        uses=(
            "log.raw_logs.search",
            "parser.log_types.list",
            "parser.get",
            "parser.run",
        ),
        evidence_path="evidence/parser/diagnose_unparsed",
    )
    def diagnose_unparsed_logs(
        self,
        log_type: str,
        lookback_hours: int = 168,
        limit: int = 5,
    ) -> UnparsedLogsDiagnosticBatch:
        """Finds unparsed raw logs for a log type and runs them against the active parser to diagnose errors."""
        return self._diagnose_unparsed_wf.execute(
            log_type=log_type,
            lookback_hours=lookback_hours,
            limit=limit,
        )

    @capability(
        capability_id="parser.extensions.search",
        name="Search Parser Extensions",
        description="Discovers parser extensions and dynamic parsing configurations across log types.",
        category="parser",
        mcp_tool_name="search_parser_extensions",
        composed=False,
        evidence_path="evidence/parser/extensions/search",
    )
    def search_parser_extensions(
        self,
        log_type: str = "-",
        query: str = "",
        limit: int = 50,
    ) -> ParserExtensionBatch:
        """Discovers parser extensions across log types."""
        return self._search_parser_extensions_wf.execute(
            log_type=log_type,
            query=query,
            limit=limit,
        )

    @capability(
        capability_id="parser.extensions.get",
        name="Parser Extension Deep Inspection",
        description="Retrieves full parser extension configuration, decoded snippet, and test log.",
        category="parser",
        mcp_tool_name="get_parser_extension",
        composed=False,
        evidence_path="evidence/parser/extensions/get",
    )
    def get_parser_extension(self, log_type: str, extension_id: str) -> ParserExtensionDetail:
        """Retrieves full parser extension configuration, decoded snippet, and test log."""
        return self._get_parser_extension_wf.execute(log_type=log_type, extension_id=extension_id)

    @capability(
        capability_id="parser.log_type_setting.get",
        name="Get Parser Log Type Setting",
        description="Retrieves autonomous parsing settings and extraction type for a specific log type.",
        category="parser",
        mcp_tool_name="get_log_type_setting",
        composed=False,
        evidence_path="evidence/parser/settings",
    )
    def get_log_type_setting(self, log_type: str) -> LogTypeSetting:
        """Retrieves autonomous parsing settings for a log type."""
        return self._get_log_type_setting_wf.execute(log_type=log_type)

    @capability(
        capability_id="parser.audit_health",
        name="Audit SIEM Parser Health",
        description="Audits and correlates SIEM parser states, CBN version drift, extension conflicts, and Health Hub telemetry.",
        category="parser",
        mcp_tool_name="audit_parser_health",
        composed=True,
        uses=("parser.search", "parser.extensions.search", "dashboard.execute_query"),
        evidence_path="evidence/parser/audit_health",
    )
    def audit_parser_health(self, lookback_days: int = 7) -> ParserHealthReport:
        """Audits all configured SIEM parsers and extensions against Health Hub telemetry and version drift."""
        return self._audit_parser_health_wf.execute(lookback_days=lookback_days)

    def audit_udm_field_population(
        self,
        field_paths: List[str],
        vendor_product: Optional[str] = None,
        lookback_days: int = 30,
        schema_cache: Optional[Any] = None,
    ) -> Dict[str, Dict[str, Any]]:
        """Audits live UDM field population for detection rule telemetry."""
        return self._audit_udm_population_wf.execute(
            field_paths=field_paths,
            vendor_product=vendor_product,
            lookback_days=lookback_days,
            schema_cache=schema_cache,
        )

    @capability(
        capability_id="ingestion.labels.analyze",
        name="Analyze Active Ingestion Labels",
        description="Analyzes active ingestion labels across log types via native GoogleSQL, classifying auto-generated vs custom tags.",
        category="ingestion",
        mcp_tool_name="analyze_ingestion_labels",
        composed=False,
        kind="query",
        cardinality="single",
        evidence_path="evidence/ingestion/labels",
    )
    def analyze_ingestion_labels(self, lookback_days: int = 7) -> List[IngestionLabelMetric]:
        """Analyzes active ingestion labels and tagging consistency across log types."""
        return self._analyze_ingestion_labels_wf.execute(lookback_days=lookback_days)

    @capability(
        capability_id="ingestion.namespaces.analyze",
        name="Analyze Active UDM Namespaces",
        description="Analyzes active UDM namespaces and flags potential RFC 1918 overlapping IP collisions across network telemetry.",
        category="ingestion",
        mcp_tool_name="analyze_namespaces",
        composed=False,
        kind="query",
        cardinality="single",
        evidence_path="evidence/ingestion/namespaces",
    )
    def analyze_namespaces(self, lookback_days: int = 7) -> List[NamespaceMetric]:
        """Analyzes active UDM namespaces and detects RFC 1918 private IP collision risks."""
        return self._analyze_namespaces_wf.execute(lookback_days=lookback_days)

    @capability(
        capability_id="ingestion.rbac_alignment.audit",
        name="Audit Data RBAC Alignment",
        description="Audits Data Access Labels against active telemetry tags and namespaces, detecting unreferenced or broken scoping rules.",
        category="ingestion",
        mcp_tool_name="audit_data_rbac_alignment",
        composed=False,
        kind="query",
        cardinality="single",
        evidence_path="evidence/ingestion/rbac_alignment",
    )
    def audit_data_rbac_alignment(
        self,
        active_label_keys: Optional[Set[str]] = None,
        active_namespaces: Optional[Set[str]] = None,
    ) -> List[DataRbacLabelReference]:
        """Audits Data Access Labels for backing in active telemetry tags and namespaces."""
        return self._audit_data_rbac_alignment_wf.execute(
            active_label_keys=active_label_keys,
            active_namespaces=active_namespaces,
        )

    @capability(
        capability_id="ingestion.labels_and_namespaces.analyze",
        name="Analyze Ingestion Labels, Namespaces and Data RBAC Hygiene",
        description="Performs unified hygiene audit across active ingestion labels, UDM namespaces, default untagged telemetry volume, and Data Access Scopes.",
        category="ingestion",
        mcp_tool_name="analyze_labels_and_namespaces",
        composed=True,
        uses=(
            "ingestion.labels.analyze",
            "ingestion.namespaces.analyze",
            "ingestion.rbac_alignment.audit",
            "data_rbac.label.search",
        ),
        evidence_path="evidence/ingestion/labels_and_namespaces",
    )
    def analyze_labels_and_namespaces(self, lookback_days: int = 7) -> NamespaceLabelAnalysisReport:
        """Executes full hygiene audit across ingestion labels, namespaces, and Data RBAC."""
        return self._analyze_namespace_labels_wf.execute(lookback_days=lookback_days)
