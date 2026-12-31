"""Engine mixin: UDM search, raw logs, events, entities, IOCs, enrichment."""

from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple, Union


from secops_engine_sdk.engine.domain import (
    EnterpriseIocBatch,
    EntityInvestigationReport,
    EntitySummaryResult,
    EntityType,
    EventInvestigation,
    EventReference,
    FieldFilter,
    EnrichmentCombinationBatch,
    EnrichmentControlBatch,
    EnrichmentControlDetail,
    SearchBatchResult,
    SearchRequest,
    SearchSession,
    StatsSearchRequest,
    StatsSearchResult,
    StatsSearchSession,
    coerce_entity_type,
    coerce_field_filters,
    ProductSourceStatsBatch,
    RawLogValidationResult,
    RawLogSearchResult,
)
from secops_engine_sdk.engine.entity_detector import DetectedEntity, detect_entity
from secops_engine_sdk.engine.workflows.enrichment import (
    GetEnrichmentControlWorkflow,
    ListEnrichmentCombinationsWorkflow,
    SearchEnrichmentControlsWorkflow,
)
from secops_engine_sdk.engine.workflows.entity_search import (
    InvestigateEntityWorkflow,
    SearchEntityGraphWorkflow,
    SearchEnterpriseIocsWorkflow,
    SummarizeEntityWorkflow,
)
from secops_engine_sdk.engine.workflows.investigate_event import InvestigateEventWorkflow
from secops_engine_sdk.engine.workflows.raw_log_search import (
    QueryProductSourceStatsWorkflow,
    SearchRawLogsWorkflow,
    ValidateRawLogQueryWorkflow,
)
from secops_engine_sdk.engine.workflows.refine_search import (
    RefineSearchWorkflow,
    SearchFromEntityWorkflow,
)
from secops_engine_sdk.engine.workflows.search_udm import SearchUDMWorkflow
from secops_engine_sdk.engine.workflows.search_udm_stats import SearchUDMStatsWorkflow
from secops_engine_sdk.engine.workflows.udm_aggregate import AggregateUdmWorkflow
from secops_engine_sdk.engine.workflows.udm_query_assist import FindUdmFieldValuesWorkflow, TranslateUdmQueryWorkflow
from secops_engine_sdk.engine.domain import UdmAggregateResult, UdmFieldValueMatches, UdmQueryTranslation
from secops_engine_sdk.engine.domain import (
    LogCostAnalysisReport,
)
from secops_engine_sdk.engine.workflows.log_cost import AnalyzeLogCostWorkflow, GetLatestLogCostWorkflow
from secops_engine_sdk.engine.facade._base import capability
from secops_engine_sdk.engine.facade._helpers import _resolve_time_window


class SearchMixin:
    """UDM search, raw logs, events, entities, IOCs, enrichment."""

    _WORKFLOWS = {
        "_search_udm_wf": lambda e: SearchUDMWorkflow(e.adapter),
        "_search_udm_stats_wf": lambda e: SearchUDMStatsWorkflow(e.adapter),
        "_aggregate_udm_wf": lambda e: AggregateUdmWorkflow(e.adapter),
        "_find_udm_field_values_wf": lambda e: FindUdmFieldValuesWorkflow(e.adapter),
        "_translate_udm_query_wf": lambda e: TranslateUdmQueryWorkflow(e.adapter),
        "_query_product_source_stats_wf": lambda e: QueryProductSourceStatsWorkflow(e.adapter),
        "_validate_raw_log_query_wf": lambda e: ValidateRawLogQueryWorkflow(e.adapter),
        "_search_raw_logs_wf": lambda e: SearchRawLogsWorkflow(e.adapter),
        "_investigate_event_wf": lambda e: InvestigateEventWorkflow(e.adapter),
        "_refine_search_wf": lambda e: RefineSearchWorkflow(e._search_udm_wf),
        "_search_from_entity_wf": lambda e: SearchFromEntityWorkflow(e._search_udm_wf),
        "_list_enrichment_combinations_wf": lambda e: ListEnrichmentCombinationsWorkflow(e.adapter),
        "_search_enrichment_controls_wf": lambda e: SearchEnrichmentControlsWorkflow(e.adapter),
        "_get_enrichment_control_wf": lambda e: GetEnrichmentControlWorkflow(e.adapter),
        "_search_entity_graph_wf": lambda e: SearchEntityGraphWorkflow(e._search_udm_wf),
        "_search_enterprise_iocs_wf": lambda e: SearchEnterpriseIocsWorkflow(e.adapter),
        "_summarize_entity_wf": lambda e: SummarizeEntityWorkflow(e.adapter),
        "_investigate_entity_wf": lambda e: InvestigateEntityWorkflow(
            e._search_entity_graph_wf,
            e._search_from_entity_wf,
            e._search_enterprise_iocs_wf,
            e._search_cases_wf,
            e._summarize_entity_wf,
        ),
        "_analyze_log_cost_wf": lambda e: AnalyzeLogCostWorkflow(e.adapter, store=e.evidence_store),
        "_get_latest_log_cost_wf": lambda e: GetLatestLogCostWorkflow(e.adapter, store=e.evidence_store),
    }

    @capability(
        capability_id="search.udm",
        name="UDM Search (End-to-End)",
        description="Validates, initiates, incrementally streams, and manages lifecycle of UDM search queries.",
        category="search",
        mcp_tool_name="search_udm",
        composed=True,
        agent={"tenant_read_only": True},
        evidence_path="evidence/search/udm",
    )
    def search_udm(
        self,
        request: Optional[Union[SearchRequest, str]] = None,
        query: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        lookback_hours: int = 24,
        receive_limit: int = 10000,
        limit: Optional[int] = None,
        batch_size: int = 2000,
        customer_id: Optional[str] = None,
        project_id: Optional[str] = None,
        location: Optional[str] = None,
        materialize_budget: Optional[int] = None,
        dialect: Optional[str] = None,
        user_sql: Optional[str] = None,
        on_batch: Optional[Callable[[SearchBatchResult, SearchSession], None]] = None,
        on_state_change: Optional[Callable[[SearchSession], None]] = None,
        cancel_token: Optional[Callable[[], bool]] = None,
        case_insensitive: bool = True,
        generate_ai_overview: bool = False,
        max_values_per_field: int = 60,
        include_detections: bool = True,
        include_prevalence: bool = True,
        aggregation_fields: Optional[List[str]] = None,
    ) -> SearchSession:
        """Executes the canonical UDM Search workflow.

        Supports polymorphic invocation:
        - Passing a pre-built SearchRequest: `engine.search_udm(request)`
        - Passing a query string positionally: `engine.search_udm("metadata.log_type = ...", start_time=..., end_time=...)`
        - Passing flat keyword arguments: `engine.search_udm(query="...", start_time="...", end_time="...")`

        The session carries ``search_stats`` (also exposed as
        ``total_matched``, ``available_count``, ``too_many_events``/``capped``,
        ``timeline``, ``activity_timeline``, ``field_aggregations`` and
        ``aggregates_sampled``). The server materializes at most 30 000
        matches; with ``capped`` every count and aggregate is a sample.

        Options: ``generate_ai_overview`` (default False; the SDK never parsed
        the overview), ``case_insensitive`` (default True, as before),
        ``include_detections`` / ``include_prevalence`` (default True; set
        False for a lean, cheaper request), ``max_values_per_field`` and
        ``aggregation_fields`` (subset of field paths to keep in
        ``field_aggregations``; None keeps all).

        Failures are returned, not raised: a query the server rejects (for
        example single-quoted string literals, ``metadata.event_type = 'X'``;
        UDM uses double quotes) yields a session with ``lifecycle=FAILED``,
        zero events and the reason in ``error``. Check ``session.succeeded``
        (or call ``session.raise_for_failure()``) before treating zero events
        as "no matching telemetry". Unknown keyword arguments raise TypeError.
        """
        if isinstance(request, SearchRequest):
            req = request
        else:
            q = query or (request if isinstance(request, str) else None)
            if not q:
                raise ValueError("A query string or SearchRequest must be provided to search_udm")
            resolved_start, resolved_end = _resolve_time_window(
                start_time=start_time,
                end_time=end_time,
                lookback_hours=lookback_hours,
            )
            effective_limit = limit if limit is not None else receive_limit
            req = SearchRequest(
                query=q,
                start_time=resolved_start,
                end_time=resolved_end,
                receive_limit=effective_limit,
                batch_size=batch_size,
                customer_id=customer_id,
                project_id=project_id,
                location=location,
                materialize_budget=materialize_budget,
                dialect=dialect,
                user_sql=user_sql,
                case_insensitive=case_insensitive,
                generate_ai_overview=generate_ai_overview,
                max_values_per_field=max_values_per_field,
                include_detections=include_detections,
                include_prevalence=include_prevalence,
                aggregation_fields=list(aggregation_fields) if aggregation_fields is not None else None,
            )

        return self._search_udm_wf.execute(
            request=req,
            on_batch=on_batch,
            on_state_change=on_state_change,
            cancel_token=cancel_token,
        )

    @capability(
        capability_id="search.udm.stats",
        name="UDM Stats Search (Aggregation & Analytics)",
        description="Validates, initiates, streams, and aggregates UDM statistics, match/outcome metrics, and multi-field grouping operations via LRO.",
        category="search",
        mcp_tool_name="search_udm_stats",
        composed=False,
        evidence_path="evidence/search/udm_stats",
    )
    def search_udm_stats(
        self,
        request: Optional[Union[StatsSearchRequest, str]] = None,
        query: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        lookback_hours: int = 24,
        max_events: int = 10000,
        case_insensitive: bool = True,
        generate_ai_overview: bool = True,
        max_values_per_field: int = 60,
        dialect: Optional[str] = None,
        user_sql: Optional[str] = None,
        on_batch: Optional[Callable[[StatsSearchResult, StatsSearchSession], None]] = None,
        on_state_change: Optional[Callable[[Any, Any, StatsSearchSession], None]] = None,
        cancel_token: Optional[Any] = None,
        poll_interval: float = 0.5,
        max_poll_seconds: float = 120.0,
        include_detections: bool = True,
        include_prevalence: bool = True,
    ) -> StatsSearchSession:
        """Executes the canonical UDM Stats Search (Aggregation & Analytics) workflow.

        ``case_insensitive``, ``generate_ai_overview``, ``max_values_per_field``,
        ``include_detections`` and ``include_prevalence`` are sent to the
        search view (they used to be ignored and hardcoded). With
        ``case_insensitive=True`` grouped string values come back lower-cased.
        """
        if isinstance(request, StatsSearchRequest):
            req = request
        else:
            q = query or (request if isinstance(request, str) else None)
            if not q:
                raise ValueError("A query string or StatsSearchRequest must be provided")
            resolved_start, resolved_end = _resolve_time_window(
                start_time=start_time,
                end_time=end_time,
                lookback_hours=lookback_hours,
            )
            req = StatsSearchRequest(
                query=q,
                start_time=resolved_start,
                end_time=resolved_end,
                max_events=max_events,
                case_insensitive=case_insensitive,
                generate_ai_overview=generate_ai_overview,
                max_values_per_field=max_values_per_field,
                dialect=dialect,
                user_sql=user_sql,
                include_detections=include_detections,
                include_prevalence=include_prevalence,
            )

        return self._search_udm_stats_wf.execute(
            request=req,
            on_batch=on_batch,
            on_state_change=on_state_change,
            cancel_token=cancel_token,
            poll_interval=poll_interval,
            max_poll_seconds=max_poll_seconds,
        )

    @capability(
        capability_id="search.udm.aggregate",
        name="Aggregate UDM Events (Bounded Grid)",
        description=(
            "Counts UDM events grouped by 0-2 allow-listed fields and an optional hour/day "
            "bucket in one synchronous dashboard SQL query; restricted, injection-safe filter "
            "grammar; lookback <= 168 h, limit <= 2000 rows with truncation flag."
        ),
        category="search",
        mcp_tool_name="aggregate_udm",
        composed=False,
        # Explicit: "aggregate" is not a known read verb. One dashboard
        # query with a hard row limit (<= 2000) -> bounded query.
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/search/udm_aggregate",
    )
    def aggregate_udm(
        self,
        filter: str = "",
        group_by: Optional[List[str]] = None,
        time_bucket: Optional[str] = None,
        lookback_hours: int = 24,
        limit: int = 500,
        metric: str = "count",
        distinct_field: Optional[str] = None,
        start_time: Optional[Union[str, datetime]] = None,
        end_time: Optional[Union[str, datetime]] = None,
        clear_cache: Optional[bool] = None,
    ) -> UdmAggregateResult:
        """Counts UDM events by 0-2 allow-listed fields and an optional UTC hour/day bucket.

        One synchronous ``dashboardQueries:execute`` call (GoogleSQL pipe
        syntax). ``group_by`` defaults to ``["metadata.log_type"]``; pass ``[]``
        for a single total. ``filter`` is a restricted UDM-search predicate
        (``field = "value"``, ``!=``, ``<``/``<=``/``>``/``>=``, AND/OR/NOT,
        parentheses) over the same allow-list, translated to SQL with escaped
        literals; anything else raises ``UdmFilterError``. ``metric`` is
        ``count`` or ``count_distinct`` (with a scalar ``distinct_field``).

        Bounds (ValueError): lookback / window <= 168 h, 1 <= limit <= 2000,
        at most 2 group_by fields. ``truncated`` is True when more than
        ``limit`` rows exist (the SDK requests limit + 1). Query errors raise.
        See ``engine/workflows/udm_aggregate.py`` for the allow-list and the
        repeated-field (per-value) semantics.
        """
        return self._aggregate_udm_wf.execute(
            filter=filter,
            group_by=["metadata.log_type"] if group_by is None else group_by,
            time_bucket=time_bucket,
            lookback_hours=lookback_hours,
            limit=limit,
            metric=metric,
            distinct_field=distinct_field,
            start_time=start_time,
            end_time=end_time,
            clear_cache=clear_cache,
        )

    @capability(
        capability_id="search.udm.field_values",
        name="Find UDM Field Values",
        description="Finds UDM field paths whose recent values match a text fragment (:findUdmFieldValues), for query autocomplete.",
        category="search",
        mcp_tool_name="find_udm_field_values",
        composed=False,
        # Explicit: read-only GET; one page capped by page_size (<= 1000).
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/search/udm_field_values",
    )
    def find_udm_field_values(
        self,
        query: str,
        page_size: int = 20,
        page_token: Optional[str] = None,
    ) -> UdmFieldValueMatches:
        """Finds UDM field paths whose recent values match ``query`` (autocomplete).

        Read-only ``GET :findUdmFieldValues``. Matches can come from any UDM
        field (including user ids and registry values); project before showing
        them to untrusted users.
        """
        return self._find_udm_field_values_wf.execute(query=query, page_size=page_size, page_token=page_token)

    @capability(
        capability_id="search.udm.translate",
        name="Translate Natural Language to UDM Query",
        description="Translates natural-language text into a UDM search query and optional time range (:translateUdmQuery). Does not run the query.",
        category="search",
        mcp_tool_name="translate_udm_query",
        composed=False,
        # Explicit: read-only POST returning one translation.
        kind="query",
        cardinality="single",
        evidence_path="evidence/search/udm_translate",
    )
    def translate_udm_query(self, text: str) -> UdmQueryTranslation:
        """Translates natural language into a UDM search query (+ optional time range).

        Read-only ``POST :translateUdmQuery``; does not run the query. Whether
        it consumes Gemini quota is UNKNOWN.
        """
        return self._translate_udm_query_wf.execute(text=text)

    @capability(
        capability_id="log.product_sources.stats",
        name="Query Product Source Statistics",
        description="Queries product log sources, data ingestion volumes, and active sources in the tenant.",
        category="log",
        mcp_tool_name="query_product_source_stats",
        composed=False,
        # Explicit: aggregate with one row per product source, not raw events. Time bounds no
        # longer count as filters, so this would otherwise be uncallable by agents.
        cardinality="bounded",
        evidence_path="evidence/log/product_sources_stats",
    )
    def query_product_source_stats(
        self,
        start_time: Optional[Union[str, datetime]] = None,
        end_time: Optional[Union[str, datetime]] = None,
        lookback_hours: int = 24,
    ) -> ProductSourceStatsBatch:
        """Queries product source statistics and ingested data sizes across the evaluation window."""
        return self._query_product_source_stats_wf.execute(
            start_time=start_time,
            end_time=end_time,
            lookback_hours=lookback_hours,
        )

    @capability(
        capability_id="log.query.validate_query",
        name="Validate Raw Log Query Syntax",
        description="Validates raw log search query syntax against Chronicle query compiler.",
        category="log",
        mcp_tool_name="validate_raw_log_query",
        composed=False,
        evidence_path="evidence/log/validate_query",
    )
    def validate_raw_log_query(
        self,
        query: str,
        allow_unreplaced_placeholders: bool = False,
    ) -> RawLogValidationResult:
        """Validates raw log search query syntax against Chronicle query compiler."""
        return self._validate_raw_log_query_wf.execute(
            query=query,
            allow_unreplaced_placeholders=allow_unreplaced_placeholders,
        )

    @capability(
        capability_id="log.raw_logs.search",
        name="Search Raw Logs",
        description="Searches unparsed or unnormalized raw log records matching queries, log types, and time ranges.",
        category="log",
        mcp_tool_name="search_raw_logs",
        composed=False,
        evidence_path="evidence/log/raw_logs_search",
    )
    def search_raw_logs(
        self,
        query: str,
        start_time: Optional[Union[str, datetime]] = None,
        end_time: Optional[Union[str, datetime]] = None,
        lookback_hours: int = 24,
        log_types: Optional[Union[str, List[str]]] = None,
        case_sensitive: bool = False,
        page_size: int = 1000,
        max_aggregations: int = 60,
    ) -> RawLogSearchResult:
        """Searches unparsed or unnormalized raw log records matching queries, log types, and time ranges.

        ``query`` uses the raw-log form (``raw = "text"``, ``raw = /regex/``,
        ``parsed = false``); a bare term is wrapped as ``raw = "term"`` and
        ``query_rewritten`` is set. ``log_types`` are names (``"OKTA"``) or
        ``.../logTypes/<name>`` resource names. The server applies the log-type filter
        after its page limit, so filtered searches request at least 1000 baseline
        matches and cap the result at ``page_size``; rare types can still return fewer
        than exist (``has_more``).
        """
        return self._search_raw_logs_wf.execute(
            query=query,
            start_time=start_time,
            end_time=end_time,
            lookback_hours=lookback_hours,
            log_types=log_types,
            case_sensitive=case_sensitive,
            page_size=page_size,
            max_aggregations=max_aggregations,
        )

    @capability(
        capability_id="event.investigate",
        name="Event Deep Investigation",
        description="Retrieves canonical UDM fields and raw log payload with complete provenance.",
        category="event",
        mcp_tool_name="investigate_event",
        composed=True,
        agent={"tenant_read_only": True},
        evidence_path="evidence/event/investigate",
    )
    def investigate_event(
        self,
        event_ref: Optional[Union[EventReference, Dict[str, Any], str]] = None,
        event_id: Optional[str] = None,
        event: Optional[Union[EventReference, Dict[str, Any], str]] = None,
        eager_load_raw_log: bool = False,
        **kwargs: Any,
    ) -> EventInvestigation:
        """Executes the Event Investigation workflow.

        Accepts:
        - `event_ref`: EventReference, UDM event dictionary/object, or event ID string.
        - `event_id`: Alternative keyword argument for string ID.
        - `event`: Alternative keyword argument for event reference/dict.
        """
        target = event_ref if event_ref is not None else (event_id or event or kwargs.get("id"))
        if target is None:
            raise ValueError("investigate_event requires an event reference, ID string, or event dictionary.")
        return self._investigate_event_wf.execute(
            event_ref=target,
            eager_load_raw_log=eager_load_raw_log,
        )

    @capability(
        capability_id="search.refine",
        name="Filter-Based Search Refinement",
        description="Refines existing queries by applying structured inclusion/exclusion filters on UDM paths.",
        category="search",
        mcp_tool_name="refine_search",
        composed=True,
        uses=("search.udm",),
        evidence_path="evidence/search/refine",
    )
    def refine_search(
        self,
        base: Union[str, SearchSession],
        filters: Union[List[Union[FieldFilter, Dict[str, Any], Tuple[Any, ...]]], FieldFilter, Dict[str, Any], Tuple[Any, ...]],
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        receive_limit: int = 10000,
        batch_size: int = 2000,
        parent_event_id: Optional[str] = None,
        on_batch: Optional[Callable[[SearchBatchResult, SearchSession], None]] = None,
        on_state_change: Optional[Callable[[SearchSession], None]] = None,
        cancel_token: Optional[Callable[[], bool]] = None,
    ) -> SearchSession:
        """Executes the Search Refinement workflow.

        Supports polymorphic filters:
        - List of FieldFilter objects
        - Single FieldFilter object
        - Dict or list of dicts: {"field": "principal.ip", "operator": "=", "value": "1.2.3.4"}
        - Tuple or list of tuples: ("principal.ip", "=", "1.2.3.4") or ("principal.ip", "1.2.3.4")
        """
        coerced_filters = coerce_field_filters(filters)
        return self._refine_search_wf.execute(
            base=base,
            filters=coerced_filters,
            start_time=start_time,
            end_time=end_time,
            receive_limit=receive_limit,
            batch_size=batch_size,
            parent_event_id=parent_event_id,
            on_batch=on_batch,
            on_state_change=on_state_change,
            cancel_token=cancel_token,
        )

    @capability(
        capability_id="search.from_entity",
        name="Entity Contextual Pivot Search",
        description="Translates high-level entity artifacts into canonical UDM query expressions.",
        category="search",
        mcp_tool_name="search_from_entity",
        composed=True,
        uses=("search.udm",),
        evidence_path="evidence/search/from_entity",
    )
    def search_from_entity(
        self,
        entity_type: Union[EntityType, str],
        entity_value: str,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        lookback_hours: int = 24,
        receive_limit: int = 10000,
        batch_size: int = 2000,
        on_batch: Optional[Callable[[SearchBatchResult, SearchSession], None]] = None,
        on_state_change: Optional[Callable[[SearchSession], None]] = None,
        cancel_token: Optional[Callable[[], bool]] = None,
    ) -> SearchSession:
        """Executes a canonical entity pivot search workflow.

        Supports polymorphic entity_type (EntityType enum member or case-insensitive string alias
        such as 'ip', 'hostname', 'user', 'hash', 'domain', 'email').
        """
        coerced_type = coerce_entity_type(entity_type)
        resolved_start, resolved_end = _resolve_time_window(
            start_time=start_time,
            end_time=end_time,
            lookback_hours=lookback_hours,
        )
        return self._search_from_entity_wf.execute(
            entity_type=coerced_type,
            entity_value=entity_value,
            start_time=resolved_start,
            end_time=resolved_end,
            receive_limit=receive_limit,
            batch_size=batch_size,
            on_batch=on_batch,
            on_state_change=on_state_change,
            cancel_token=cancel_token,
        )

    def search_unique_entities(
        self,
        filter_expr: Optional[str] = None,
        page_size: int = 50,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Searches or lists unique entities across the SecOps instance."""
        return self.adapter.search_unique_entities(
            filter_expr=filter_expr,
            page_size=page_size,
            page_token=page_token,
        )

    @capability(
        capability_id="enrichment.combination.list",
        name="List Enrichment Combinations",
        description="Discovers available enrichment types, target log types, and enrichment sources.",
        category="enrichment",
        mcp_tool_name="list_enrichment_combinations",
        composed=False,
        evidence_path="evidence/enrichment/combination/list",
    )
    def list_enrichment_combinations(
        self,
        enrichment_type: str = "ALL",
        target_log_type: str = "",
        limit: int = 100,
    ) -> EnrichmentCombinationBatch:
        """Discovers available entity enrichment combinations."""
        return self._list_enrichment_combinations_wf.execute(
            enrichment_type=enrichment_type,
            target_log_type=target_log_type,
            limit=limit,
        )

    @capability(
        capability_id="enrichment.control.search",
        name="Search Deployed Enrichment Controls",
        description="Discovers and filters deployed enrichment controls that restrict entity enrichments.",
        category="enrichment",
        mcp_tool_name="search_enrichment_controls",
        composed=False,
        evidence_path="evidence/enrichment/control/search",
    )
    def search_enrichment_controls(
        self,
        query: str = "",
        enrichment_type: str = "ALL",
        limit: int = 100,
    ) -> EnrichmentControlBatch:
        """Discovers and filters deployed enrichment controls."""
        return self._search_enrichment_controls_wf.execute(
            query=query,
            enrichment_type=enrichment_type,
            limit=limit,
        )

    @capability(
        capability_id="enrichment.control.get",
        name="Enrichment Control Deep Inspection",
        description="Retrieves full configuration and timing rules for a deployed enrichment control.",
        category="enrichment",
        mcp_tool_name="get_enrichment_control",
        composed=False,
        evidence_path="evidence/enrichment/control/get",
    )
    def get_enrichment_control(self, control_id: str) -> EnrichmentControlDetail:
        """Retrieves deep configuration of a deployed enrichment control."""
        return self._get_enrichment_control_wf.execute(control_id=control_id)

    def detect_entity(self, value: str, hint: Optional[str] = None) -> DetectedEntity:
        """Detects entity indicator type, category, and canonical graph & event queries.

        Pass ``hint`` (our EntityType names or SOAR involved-entity type strings) to
        override the regex heuristics when the caller already knows the type.
        """
        return detect_entity(value, hint=hint)

    @capability(
        capability_id="entity.search_udm",
        name="UDM Entity Graph Search",
        description="Executes streaming searches across the native UDM entity graph (graph.entity.*).",
        category="entity",
        mcp_tool_name="search_entity_udm",
        composed=True,
        uses=("search.udm",),
        evidence_path="evidence/entity/search_udm",
    )
    def search_entity_graph(
        self,
        indicator_or_field: str,
        value: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        receive_limit: int = 10000,
        batch_size: int = 2000,
        hint: Optional[str] = None,
        on_batch: Optional[Callable[[SearchBatchResult, SearchSession], None]] = None,
        on_state_change: Optional[Callable[[SearchSession], None]] = None,
        cancel_token: Optional[Callable[[], bool]] = None,
    ) -> SearchSession:
        """Executes streaming search against the UDM entity graph (graph.entity.*).

        Pass ``hint`` (SOAR entity_type or our EntityType) to bypass the ambiguous
        regex classification when the type is already known.
        """
        return self._search_entity_graph_wf.execute(
            indicator_or_field=indicator_or_field,
            value=value,
            start_time=start_time,
            end_time=end_time,
            receive_limit=receive_limit,
            batch_size=batch_size,
            hint=hint,
            on_batch=on_batch,
            on_state_change=on_state_change,
            cancel_token=cancel_token,
        )

    @capability(
        capability_id="ioc.search_enterprise",
        name="Enterprise-Wide IoC Intelligence Search",
        description="Searches enterprise IoC matches and Mandiant breach intelligence for indicators.",
        category="ioc",
        mcp_tool_name="search_enterprise_iocs",
        composed=False,
        cardinality="bounded",
        evidence_path="evidence/ioc/search_enterprise",
    )
    def search_enterprise_iocs(
        self,
        value: str,
        value_type: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        max_matches: int = 10000,
        add_mandiant_attributes: bool = True,
        lookback_days: Optional[int] = None,
    ) -> EnterpriseIocBatch:
        """Searches enterprise-wide IoC matches and Mandiant threat intel for an indicator.

        Without ``start_time`` the window is all time (epoch), or the last
        ``lookback_days`` when given. Supported value types (detected when omitted):
        ASSET_IP_ADDRESS, HOSTNAME, DOMAIN_NAME, HASH_MD5, HASH_SHA1, HASH_SHA256, MAC.
        Emails, usernames and URLs are not supported by the endpoint and raise
        ValueError before any call.
        """
        return self._search_enterprise_iocs_wf.execute(
            value=value,
            value_type=value_type,
            start_time=start_time,
            end_time=end_time,
            max_matches=max_matches,
            add_mandiant_attributes=add_mandiant_attributes,
            lookback_days=lookback_days,
        )

    @capability(
        capability_id="entity.summarize",
        name="Entity Summarization Profile",
        description="Retrieves entity timeline intervals, prevalence metrics, and metadata.",
        category="entity",
        mcp_tool_name="summarize_entity",
        composed=False,
        cardinality="single",
        evidence_path="evidence/entity/summarize",
    )
    def summarize_entity(
        self,
        entity_id: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        return_alerts: bool = False,
        return_prevalence: Optional[bool] = None,
        include_all_udm_event_types: bool = True,
        field_value: Optional[str] = None,
        value_type: Optional[str] = None,
    ) -> EntitySummaryResult:
        """Retrieves an entity summary: entities, first/last seen, prevalence, file metadata.

        Look up by ``entity_id`` or by ``field_value`` (+ ``value_type``, a
        FieldAndValue.ValueType: ASSET_IP_ADDRESS, HOSTNAME, DOMAIN_NAME, HASH_MD5,
        HASH_SHA1, HASH_SHA256, EMAIL, USERNAME, MAC; aliases such as IP, USER_ID or
        EMAIL_ADDRESS are mapped; detected when omitted). URLs and file paths have no
        value type: use ``search_entity_graph``.

        ``return_prevalence=None`` (default) requests prevalence only for domains and
        hashes (the API rejects it for IPs, hostnames, users and emails); by
        ``entity_id`` it is off unless set. Prevalence comes back in
        ``prevalence_timeline``.
        """
        return self._summarize_entity_wf.execute(
            entity_id=entity_id,
            field_value=field_value,
            value_type=value_type,
            start_time=start_time,
            end_time=end_time,
            return_alerts=return_alerts,
            return_prevalence=return_prevalence,
            include_all_udm_event_types=include_all_udm_event_types,
        )

    @capability(
        capability_id="entity.investigate",
        name="Unified Cross-Engine Entity Investigation",
        description="Correlates an indicator across UDM Entity Graph, UDM Events, Enterprise IoC Intelligence, and SOAR Cases.",
        category="entity",
        mcp_tool_name="investigate_entity",
        composed=True,
        uses=("entity.search_udm", "search.from_entity", "ioc.search_enterprise", "case.search", "entity.summarize"),
        evidence_path="evidence/entity/investigate",
    )
    def investigate_entity(
        self,
        indicator: str,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        max_events: int = 50,
        include_cases: bool = True,
    ) -> EntityInvestigationReport:
        """Executes full cross-engine correlation across Entity Graph, UDM Events, IoCs, and SOAR Cases."""
        return self._investigate_entity_wf.execute(
            indicator=indicator,
            start_time=start_time,
            end_time=end_time,
            max_events=max_events,
            include_cases=include_cases,
        )

    @capability(
        capability_id="log_cost.analyze",
        name="Analyze Log Ingestion Cost and FinOps Optimization",
        description="Analyzes ingestion telemetry from Chronicle, isolates bloated log types, models costs across Standard/Enterprise/Enterprise Plus tiers, and synthesizes FinOps recommendations.",
        category="log",
        mcp_tool_name="analyze_log_costs",
        composed=True,
        uses=("dashboard.execute_query",),
        evidence_path="evidence/log_cost/analyze",
    )
    def analyze_log_costs(
        self,
        lookback_days: int = 7,
        pricing_tier: str = "ENTERPRISE",
        bloat_threshold_bytes: int = 2048,
    ) -> LogCostAnalysisReport:
        """Executes ingestion telemetry analysis, multi-tier pricing, and FinOps evaluation."""
        return self._analyze_log_cost_wf.execute(
            lookback_days=lookback_days,
            pricing_tier=pricing_tier,
            bloat_threshold_bytes=bloat_threshold_bytes,
        )

    @capability(
        capability_id="log_cost.get_latest",
        name="Get Latest Log Cost and FinOps Analysis Report",
        description="Retrieves the most recent log cost and FinOps analysis report from Evidence Fabric.",
        category="log",
        mcp_tool_name="get_latest_log_costs",
        composed=False,
        kind="query",
        cardinality="single",
    )
    def get_latest_log_costs(self, fallback_if_empty: bool = True) -> Optional[Dict[str, Any]]:
        """Retrieves the latest cached or persisted Log Cost Analysis Report from Evidence Fabric."""
        return self._get_latest_log_cost_wf.execute(fallback_if_empty=fallback_if_empty)
