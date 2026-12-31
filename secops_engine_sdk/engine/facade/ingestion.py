"""Engine mixin: Parsers, feeds, ingestion labels and namespaces."""

from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Union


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
from secops_engine_sdk.engine.workflows.parser_lifecycle import ParserLifecycleWorkflow
from secops_engine_sdk.engine.workflows.feed_lifecycle import FeedLifecycleWorkflow
from secops_engine_sdk.engine.domain import FeedWriteResult
from secops_engine_sdk.engine.workflows.parser_extension_lifecycle import ParserExtensionLifecycleWorkflow
from secops_engine_sdk.engine.domain import ParserExtensionWriteResult, ParserWriteResult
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
from secops_engine_sdk.engine.domain import DataImportResult, ForwarderSummary
from secops_engine_sdk.engine.workflows.data_import import DataImportWorkflow, ForwarderWorkflow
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
        "_parser_lifecycle_wf": lambda e: ParserLifecycleWorkflow(e.adapter, run_parser_workflow=e._run_parser_wf),
        "_feed_lifecycle_wf": lambda e: FeedLifecycleWorkflow(e.adapter),
        "_parser_extension_lifecycle_wf": lambda e: ParserExtensionLifecycleWorkflow(e.adapter),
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
        "_forwarder_wf": lambda e: ForwarderWorkflow(e.adapter),
        "_data_import_wf": lambda e: DataImportWorkflow(e.adapter, raw_search=e.search_raw_logs, udm_search=e.search_udm),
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
        capability_id="feed.create",
        name="Create Feed",
        description=(
            "Creates an ingestion feed (ACTIVE immediately) from a source type, log type and settings checked against the feed schema (required fields, settings key); credentials are redacted in results."
        ),
        category="feed",
        mcp_tool_name="create_feed",
        composed=False,
        side_effects=["create_feed"],
        evidence_path="evidence/feed/create",
    )
    def create_feed(
        self,
        display_name: str,
        log_type: str,
        source_type: str,
        settings: Optional[Dict[str, Any]] = None,
        namespace: Optional[str] = None,
        labels: Optional[Dict[str, str]] = None,
        details: Optional[Dict[str, Any]] = None,
        validate_schema: bool = True,
    ) -> FeedWriteResult:
        """Creates a feed. ``settings`` are the source type's settings fields (snake or camel case);
        ``details`` is a raw escape hatch that skips schema checks. The feed starts ACTIVE."""
        return self._feed_lifecycle_wf.create(display_name=display_name, log_type=log_type, source_type=source_type,
                                              settings=settings, namespace=namespace, labels=labels, details=details,
                                              validate_schema=validate_schema)

    @capability(
        capability_id="feed.update",
        name="Update Feed",
        description=(
            "Updates a feed's display name, settings, namespace or labels with a derived update mask (or feed_patch + update_mask); state changes go through enable/disable."
        ),
        category="feed",
        mcp_tool_name="update_feed",
        composed=False,
        side_effects=["write_feed"],
        evidence_path="evidence/feed/update",
    )
    def update_feed(
        self,
        feed_id: str,
        display_name: Optional[str] = None,
        settings: Optional[Dict[str, Any]] = None,
        namespace: Optional[str] = None,
        labels: Optional[Dict[str, str]] = None,
        feed_patch: Optional[Dict[str, Any]] = None,
        update_mask: Optional[str] = None,
    ) -> FeedWriteResult:
        """Updates a feed; ``previous_feed`` holds the configuration before (credentials redacted)."""
        return self._feed_lifecycle_wf.update(feed_id=feed_id, display_name=display_name, settings=settings,
                                              namespace=namespace, labels=labels, feed_patch=feed_patch,
                                              update_mask=update_mask)

    @capability(
        capability_id="feed.delete",
        name="Delete Feed",
        description=(
            "Permanently deletes a feed and stops its ingestion; requires confirm=True and returns the deleted configuration (credentials redacted)."
        ),
        category="feed",
        mcp_tool_name="delete_feed",
        composed=False,
        side_effects=["delete_feed"],
        evidence_path="evidence/feed/delete",
    )
    def delete_feed(self, feed_id: str, confirm: bool = False) -> FeedWriteResult:
        """Deletes a feed (permanent); needs ``confirm=True``."""
        return self._feed_lifecycle_wf.delete(feed_id=feed_id, confirm=confirm)

    @capability(
        capability_id="feed.enable",
        name="Enable Feed",
        description=(
            "Enables (resumes) a feed; no-op when already ACTIVE."
        ),
        category="feed",
        mcp_tool_name="enable_feed",
        composed=False,
        side_effects=["write_feed_state"],
        evidence_path="evidence/feed/enable",
    )
    def enable_feed(self, feed_id: str) -> FeedWriteResult:
        """Enables a feed; reports ``previous_state``."""
        return self._feed_lifecycle_wf.enable(feed_id=feed_id)

    @capability(
        capability_id="feed.disable",
        name="Disable Feed",
        description=(
            "Disables (pauses) a feed; no-op when already INACTIVE."
        ),
        category="feed",
        mcp_tool_name="disable_feed",
        composed=False,
        side_effects=["write_feed_state"],
        evidence_path="evidence/feed/disable",
    )
    def disable_feed(self, feed_id: str) -> FeedWriteResult:
        """Disables a feed; reports ``previous_state``."""
        return self._feed_lifecycle_wf.disable(feed_id=feed_id)

    @capability(
        capability_id="feed.generate_secret",
        name="Generate Feed Secret",
        description=(
            "Generates (rotates) the secret of an HTTPS push feed; requires confirm_rotation=True because the previous secret stops working. The secret is returned once."
        ),
        category="feed",
        mcp_tool_name="generate_feed_secret",
        composed=False,
        side_effects=["write_feed_secret"],
        evidence_path="evidence/feed/generate_secret",
    )
    def generate_feed_secret(self, feed_id: str, confirm_rotation: bool = False) -> FeedWriteResult:
        """Rotates an HTTPS push feed secret; the new value is in ``result.secret`` only."""
        return self._feed_lifecycle_wf.generate_secret(feed_id=feed_id, confirm_rotation=confirm_rotation)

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
        capability_id="forwarder.list",
        name="List Forwarders",
        description="Lists forwarders (read-only; the forwarder component is deprecated, end of life January 2027), for attributing imported logs.",
        category="feed",
        mcp_tool_name="list_forwarders",
        cardinality="bounded",
        evidence_path="evidence/feed/forwarders",
    )
    def list_forwarders(self) -> List[ForwarderSummary]:
        """Lists forwarders. Read-only: the SDK does not create, change or delete forwarders,
        because the forwarder component reaches end of life on January 1, 2027 and stops
        ingesting on April 1, 2027 (official docs)."""
        return self._forwarder_wf.list()

    @capability(
        capability_id="forwarder.get",
        name="Get Forwarder",
        description="Gets one forwarder by ID or resource name (read-only).",
        category="feed",
        mcp_tool_name="get_forwarder",
        evidence_path="evidence/feed/forwarder",
    )
    def get_forwarder(self, forwarder_id: str) -> ForwarderSummary:
        """Gets one forwarder by ID or resource name."""
        return self._forwarder_wf.get(forwarder_id)

    @capability(
        capability_id="log.import",
        name="Import Raw Logs",
        description="Imports raw log lines for one log type (parsed by its parser), with optional forwarder, namespace and labels; can verify arrival via raw log search. Imported data is permanent and is evaluated by detection rules.",
        category="feed",
        mcp_tool_name="import_logs",
        composed=False,
        side_effects=["import_logs"],
        evidence_path="evidence/feed/log_import",
    )
    def import_logs(
        self,
        log_type: str,
        logs: Union[str, List[str]],
        forwarder: Optional[str] = None,
        namespace: Optional[str] = None,
        labels: Optional[Dict[str, str]] = None,
        log_entry_time: Optional[Union[str, datetime]] = None,
        collection_time: Optional[Union[str, datetime]] = None,
        source_filename: Optional[str] = None,
        confirm: bool = False,
        verify_marker: Optional[str] = None,
        verify_timeout_s: float = 600.0,
    ) -> DataImportResult:
        """Imports raw logs (``logTypes/{log_type}/logs:import``).

        ``logs`` is one string per log entry (a single string is one entry; it is not
        split). ``log_type`` must be in ``list_log_types``. ``forwarder`` (ID, resource
        name or display name of an existing forwarder) is optional and sets the
        ingestion collector ID; it is never created. Without it the data shows the
        default API collector, so ``labels`` or ``namespace`` help attribution.
        Timestamps default to now; ``collection_time`` cannot precede ``log_entry_time``.
        Large imports are sent in chunks. ``confirm=True`` is required.

        With ``verify_marker`` (a string present in every entry), polls raw log search
        until all entries are found or ``verify_timeout_s`` passes.

        Side effects: the data is permanent, counts towards ingestion, and is parsed and
        evaluated by detection rules like any other data, so it can create alerts, cases
        and playbook runs.
        """
        return self._data_import_wf.import_logs(
            log_type=log_type, logs=logs, forwarder=forwarder, namespace=namespace, labels=labels,
            log_entry_time=log_entry_time, collection_time=collection_time, source_filename=source_filename,
            confirm=confirm, verify_marker=verify_marker, verify_timeout_s=verify_timeout_s,
        )

    @capability(
        capability_id="event.import_udm",
        name="Import UDM Events",
        description="Imports UDM events directly (no parser); every event needs metadata.eventTimestamp and eventType, and one invalid event rejects the request. Can verify arrival via a UDM query. Imported events are permanent and are evaluated by detection rules.",
        category="feed",
        mcp_tool_name="import_udm_events",
        composed=False,
        side_effects=["import_udm_events"],
        evidence_path="evidence/feed/udm_import",
    )
    def import_udm_events(
        self,
        events: List[Dict[str, Any]],
        confirm: bool = False,
        verify_query: Optional[str] = None,
        verify_timeout_s: float = 600.0,
    ) -> DataImportResult:
        """Imports UDM events (``events:import``).

        Events use the API's JSON field names (for example
        ``{"metadata": {"eventTimestamp": ..., "eventType": "GENERIC_EVENT", ...}}``).
        The platform rejects the whole request if any event is invalid. With
        ``verify_query`` (a UDM search matching exactly these events), polls UDM search
        until all are found or ``verify_timeout_s`` passes. ``confirm=True`` is required.
        Side effects as for ``import_logs``.
        """
        return self._data_import_wf.import_udm(events=events, confirm=confirm, verify_query=verify_query,
                                               verify_timeout_s=verify_timeout_s)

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
        capability_id="parser.create",
        name="Create Custom Parser",
        description=(
            "Creates an INACTIVE custom parser for a log type from plain-text parser (CBN) code, "
            "optionally testing sample logs first, and waits for server validation (PASS/FAIL)."
        ),
        category="parser",
        mcp_tool_name="create_parser",
        composed=False,
        side_effects=["create_parser"],
        evidence_path="evidence/parser/create",
    )
    def create_parser(
        self,
        log_type: str,
        parser_code: str,
        validated_on_empty_logs: bool = True,
        wait_for_validation: bool = True,
        timeout_s: float = 60.0,
        sample_logs: Optional[List[str]] = None,
        validation_skipped: bool = False,
    ) -> ParserWriteResult:
        """Creates a custom parser (INACTIVE). Activate it separately with ``activate_parser``.

        ``sample_logs`` (up to 50) are run through the code first; any failure aborts
        before anything is created. ``validation_skipped=True`` skips the 30-day log
        validation (needed when the log type has no recent logs; syntax is still checked).
        Keep the returned ``parser_id``: list endpoints can omit parsers of log types
        without ingestion.
        """
        return self._parser_lifecycle_wf.create(
            log_type=log_type,
            parser_code=parser_code,
            validated_on_empty_logs=validated_on_empty_logs,
            wait_for_validation=wait_for_validation,
            timeout_s=timeout_s,
            sample_logs=sample_logs,
            validation_skipped=validation_skipped,
        )

    @capability(
        capability_id="parser.copy",
        name="Copy Prebuilt Parser",
        description=(
            "Copies a Google prebuilt parser into a custom parser. The copy becomes ACTIVE immediately "
            "and replaces the prebuilt parser until deactivated; requires confirm_activation=True."
        ),
        category="parser",
        mcp_tool_name="copy_parser",
        composed=False,
        side_effects=["create_parser", "write_parser_state"],
        evidence_path="evidence/parser/copy",
    )
    def copy_parser(self, log_type: str, parser_id: str, confirm_activation: bool = False) -> ParserWriteResult:
        """Copies a prebuilt parser; the copy is ACTIVE at once (verified live)."""
        return self._parser_lifecycle_wf.copy(log_type=log_type, parser_id=parser_id,
                                              confirm_activation=confirm_activation)

    @capability(
        capability_id="parser.activate",
        name="Activate Parser",
        description=(
            "Activates a parser for its log type after its validation finishes; refuses a FAIL verdict "
            "unless forced. The previously active custom parser is deactivated by the server."
        ),
        category="parser",
        mcp_tool_name="activate_parser",
        composed=False,
        side_effects=["write_parser_state"],
        evidence_path="evidence/parser/activate",
    )
    def activate_parser(self, log_type: str, parser_id: str, force: bool = False,
                        timeout_s: float = 60.0) -> ParserWriteResult:
        """Activates a parser; ``previous_active_parser_ids`` lets you switch back."""
        return self._parser_lifecycle_wf.activate(log_type=log_type, parser_id=parser_id, force=force,
                                                  timeout_s=timeout_s)

    @capability(
        capability_id="parser.deactivate",
        name="Deactivate Parser",
        description=(
            "Deactivates an ACTIVE parser. Deactivating a custom parser falls back to the prebuilt "
            "parser; with no prebuilt parser (logs would go unparsed) or for a prebuilt parser it needs force."
        ),
        category="parser",
        mcp_tool_name="deactivate_parser",
        composed=False,
        side_effects=["write_parser_state"],
        evidence_path="evidence/parser/deactivate",
    )
    def deactivate_parser(self, log_type: str, parser_id: str, force: bool = False) -> ParserWriteResult:
        """Deactivates a parser; ``fallback_parser_id`` names the prebuilt parser now active."""
        return self._parser_lifecycle_wf.deactivate(log_type=log_type, parser_id=parser_id, force=force)

    @capability(
        capability_id="parser.delete",
        name="Delete Custom Parser",
        description="Deletes a CUSTOM parser; an ACTIVE parser needs force=True. Prebuilt parsers are refused.",
        category="parser",
        mcp_tool_name="delete_parser",
        composed=False,
        side_effects=["delete_parser"],
        evidence_path="evidence/parser/delete",
    )
    def delete_parser(self, log_type: str, parser_id: str, force: bool = False) -> ParserWriteResult:
        """Deletes a custom parser."""
        return self._parser_lifecycle_wf.delete(log_type=log_type, parser_id=parser_id, force=force)

    @capability(
        capability_id="parser.extensions.create",
        name="Create Parser Extension",
        description=(
            "Creates a parser extension (CBN snippet + sample log) for a log type after a dry run against the "
            "active parser, and waits for server validation (VALIDATED / REJECTED, with error messages). "
            "JavaScript 'code' snippets are refused; validation_skipped for log types without recent logs."
        ),
        category="parser",
        mcp_tool_name="create_parser_extension",
        composed=False,
        side_effects=["create_parser_extension"],
        evidence_path="evidence/parser/extension_create",
    )
    def create_parser_extension(
        self,
        log_type: str,
        cbn_snippet: str,
        sample_log: str,
        extra_sample_logs: Optional[List[str]] = None,
        validation_skipped: bool = False,
        dry_run: bool = True,
        wait_for_validation: bool = True,
        timeout_s: float = 180.0,
        force: bool = False,
        dry_run_parser_id: Optional[str] = None,
    ) -> ParserExtensionWriteResult:
        """Creates a parser extension (not yet LIVE; activate it with ``activate_parser_extension``).

        The snippet and samples are first run through the log type's active parser
        (``dry_run``); failures abort unless ``force``. Server validation replays up to
        10,000 logs from the last 30 days; a log type with none is REJECTED unless
        ``validation_skipped=True``. ``dry_run_parser_id`` picks the parser for the dry
        run when the active one is not listed.
        """
        return self._parser_extension_lifecycle_wf.create(
            log_type=log_type,
            cbn_snippet=cbn_snippet,
            sample_log=sample_log,
            extra_sample_logs=extra_sample_logs,
            validation_skipped=validation_skipped,
            dry_run=dry_run,
            wait_for_validation=wait_for_validation,
            timeout_s=timeout_s,
            force=force,
            dry_run_parser_id=dry_run_parser_id,
        )

    @capability(
        capability_id="parser.extensions.activate",
        name="Activate Parser Extension",
        description=(
            "Makes a validated (or validation-skipped) parser extension LIVE; the previously LIVE extension "
            "for the log type becomes ARCHIVED. REJECTED extensions are refused unless forced."
        ),
        category="parser",
        mcp_tool_name="activate_parser_extension",
        composed=False,
        side_effects=["write_parser_extension_state"],
        evidence_path="evidence/parser/extension_activate",
    )
    def activate_parser_extension(self, log_type: str, extension_id: str, force: bool = False,
                                  timeout_s: float = 180.0) -> ParserExtensionWriteResult:
        """Activates an extension; ``archived_extension_ids`` names the one it replaced."""
        return self._parser_extension_lifecycle_wf.activate(log_type=log_type, extension_id=extension_id,
                                                            force=force, timeout_s=timeout_s)

    @capability(
        capability_id="parser.extensions.delete",
        name="Delete Parser Extension",
        description="Deletes a parser extension, LIVE included (extensions have no deactivate).",
        category="parser",
        mcp_tool_name="delete_parser_extension",
        composed=False,
        side_effects=["delete_parser_extension"],
        evidence_path="evidence/parser/extension_delete",
    )
    def delete_parser_extension(self, log_type: str, extension_id: str) -> ParserExtensionWriteResult:
        """Deletes a parser extension."""
        return self._parser_extension_lifecycle_wf.delete(log_type=log_type, extension_id=extension_id)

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
