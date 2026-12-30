"""UDM search, stats, raw logs, events, IOCs, and entity results."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from typing import Any, Dict, List, Optional, Tuple, Union
from secops_engine_sdk.engine.domain.common import (
    CompletenessState,
    FieldFilter,
    FilterOperator,
    LifecycleState,
    UniversalBatchMixin,
    _to_camel_case,
    _to_snake_case,
)


class UDMEvent(dict):
    """Smart dictionary wrapper for UDM events supporting both dict indexing and attribute dot-notation.

    Subclasses standard `dict` to maintain 100% backward compatibility with code expecting a dictionary,
    while providing:
    - Transparent unwrapping of Chronicle's nested 'event' field: `ev['metadata']` works even if stored in `ev['event']['metadata']`.
    - Chained dot-notation attribute access: `ev.metadata.event_timestamp`, `ev.principal.ip`, `ev.principal.user.userid`.
    - Automatic camelCase <-> snake_case tolerance on attributes and keys.
    - Path navigation via `ev.get_field("metadata.eventTimestamp")`.
    - Convenience properties: `.timestamp`, `.event_type`, `.log_type`, `.product_name`, `.raw`.
    """

    def __getitem__(self, key: Any) -> Any:
        has_inner_event = super().__contains__("event") and isinstance(super().__getitem__("event"), dict)
        if super().__contains__(key):
            val = super().__getitem__(key)
        elif has_inner_event and key in super().__getitem__("event"):
            val = super().__getitem__("event")[key]
        elif isinstance(key, str):
            camel = _to_camel_case(key)
            snake = _to_snake_case(key)
            if super().__contains__(camel):
                val = super().__getitem__(camel)
            elif has_inner_event and camel in super().__getitem__("event"):
                val = super().__getitem__("event")[camel]
            elif super().__contains__(snake):
                val = super().__getitem__(snake)
            elif has_inner_event and snake in super().__getitem__("event"):
                val = super().__getitem__("event")[snake]
            else:
                raise KeyError(key)
        else:
            raise KeyError(key)

        if isinstance(val, dict) and not isinstance(val, UDMEvent):
            return UDMEvent(val)
        return val

    def get(self, key: Any, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            return default

    def __contains__(self, key: Any) -> bool:
        if super().__contains__(key):
            return True
        has_inner_event = super().__contains__("event") and isinstance(super().__getitem__("event"), dict)
        if has_inner_event and key in super().__getitem__("event"):
            return True
        if isinstance(key, str):
            camel = _to_camel_case(key)
            snake = _to_snake_case(key)
            if super().__contains__(camel) or super().__contains__(snake):
                return True
            if has_inner_event and (camel in super().__getitem__("event") or snake in super().__getitem__("event")):
                return True
        return False

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        try:
            return self[name]
        except KeyError:
            raise AttributeError(f"'UDMEvent' object has no attribute '{name}'")

    def __setattr__(self, name: str, value: Any) -> None:
        if name.startswith("_"):
            super().__setattr__(name, value)
        else:
            self[name] = value

    @property
    def raw(self) -> Dict[str, Any]:
        """Returns the raw underlying dictionary."""
        return dict(self)

    def to_dict(self) -> Dict[str, Any]:
        """Recursively converts UDMEvent back into standard Python dictionaries."""
        res: Dict[str, Any] = {}
        for k, v in self.items():
            if isinstance(v, UDMEvent):
                res[k] = v.to_dict()
            elif isinstance(v, dict):
                res[k] = dict(v)
            elif isinstance(v, list):
                res[k] = [item.to_dict() if isinstance(item, UDMEvent) else item for item in v]
            else:
                res[k] = v
        return res

    def get_field(self, path: str, default: Any = None) -> Any:
        """Retrieves a nested field from the UDM event using dot notation (e.g. 'principal.ip' or 'metadata.event_timestamp')."""
        if path.startswith("udm."):
            path = path[4:]
        elif path.startswith("event."):
            path = path[6:]

        curr: Any = self
        for part in path.split("."):
            if isinstance(curr, dict):
                curr = curr.get(part)
            elif isinstance(curr, list) and part.isdigit() and int(part) < len(curr):
                curr = curr[int(part)]
            else:
                return default
            if curr is None:
                return default
        return curr

    @property
    def timestamp(self) -> Optional[str]:
        """Convenience property for event timestamp."""
        ts = self.get("eventTimestamp") or self.get("event_timestamp") or self.get_field("metadata.eventTimestamp") or self.get_field("metadata.event_timestamp")
        return str(ts) if ts is not None else None

    @property
    def event_type(self) -> Optional[str]:
        """Convenience property for event type."""
        et = self.get("eventType") or self.get("event_type") or self.get_field("metadata.eventType") or self.get_field("metadata.event_type")
        return str(et) if et is not None else None

    @property
    def log_type(self) -> Optional[str]:
        """Convenience property for log type."""
        lt = self.get("logType") or self.get("log_type") or self.get_field("metadata.logType") or self.get_field("metadata.log_type")
        return str(lt) if lt is not None else None

    @property
    def product_name(self) -> Optional[str]:
        """Convenience property for product name."""
        pn = self.get("productName") or self.get("product_name") or self.get_field("metadata.productName") or self.get_field("metadata.product_name")
        return str(pn) if pn is not None else None


@dataclass
class SearchBatchResult(UniversalBatchMixin):
    """A single batch of events received from the provider."""

    events: List[Union[UDMEvent, Dict[str, Any]]] = field(default_factory=list)
    provider_event_count: int = 0
    emitted_event_count: int = 0
    more_data_available: bool = False
    provider: str = "google_secops"
    workflow_id: str = "search.udm"
    operation_id: Optional[str] = None
    requested_start_index: int = 1
    requested_end_index: int = 1
    returned_start_index: int = 1
    returned_end_index: int = 1
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    raw_response: Optional[Union[Dict[str, Any], List[Any]]] = None  # stream responses may be arrays
    # Non-event part of the final streamSearch chunk (totals, timelines, field
    # aggregations). Parsed into UdmSearchStats by the search workflow, which
    # knows the request window needed to place timeline buckets.
    search_stats_raw: Optional[Dict[str, Any]] = None
    # True once the server reported the operation done / the event list
    # complete; False while it is still running; None when the adapter does not
    # report it (the workflow then consumes the batch as before).
    operation_done: Optional[bool] = None
    # Events dropped because the streamed chunks repeated them (same metadata.id).
    duplicates_dropped: int = 0

    @property
    def batch_count(self) -> int:
        """Backward compatibility helper for emitted count."""
        return self.emitted_event_count


# Server-side cap on the number of events a UDM search materializes. Observed
# live 2026-10-10: availableResultCount/baselineEventsCount/filteredEventsCount
# are all exactly 30000 with tooManyEvents=true for a query matching ~1.1 M events.
UDM_SEARCH_SERVER_EVENT_CAP = 30000


@dataclass
class UdmTimelineBucket:
    """One timeline bucket from a UDM search (start is UTC, aligned to the bucket size)."""

    bucket_start: datetime
    count: int = 0
    baseline_count: int = 0


@dataclass
class UdmFieldValueCount:
    """A value and its event count inside a UDM search field aggregation."""

    value: Any = None
    count: int = 0
    baseline_count: int = 0


@dataclass
class UdmFieldAggregation:
    """Top values for one UDM field, as returned by the search view.

    ``values`` holds ``allValues`` when the server sent the full list, else
    ``topValues`` (``too_many_values`` is then True). ``bottom_values`` is the
    server's tail sample, kept separately.
    """

    field: str
    event_count: int = 0
    baseline_event_count: int = 0
    value_count: int = 0
    too_many_values: bool = False
    values: List[UdmFieldValueCount] = field(default_factory=list)
    bottom_values: List[UdmFieldValueCount] = field(default_factory=list)


@dataclass
class UdmSearchStats:
    """Totals and aggregates the UDM search view returns alongside events.

    All counts and aggregates are computed by the server over at most the first
    ``UDM_SEARCH_SERVER_EVENT_CAP`` matching events. When ``too_many_events`` is
    True the true match count is larger than ``total_matched`` and every
    aggregate is a sample (``aggregates_sampled``).
    """

    total_matched: Optional[int] = None
    baseline_count: Optional[int] = None
    filtered_count: Optional[int] = None
    available_count: Optional[int] = None
    too_many_events: bool = False
    timeline: List[UdmTimelineBucket] = field(default_factory=list)
    timeline_bucket_seconds: Optional[int] = None
    activity_timeline: List[UdmTimelineBucket] = field(default_factory=list)
    activity_timeline_bucket_seconds: Optional[int] = None
    field_aggregations: List[UdmFieldAggregation] = field(default_factory=list)
    grouped_field_aggregations: List[UdmFieldAggregation] = field(default_factory=list)
    server_event_cap: int = UDM_SEARCH_SERVER_EVENT_CAP

    @property
    def capped(self) -> bool:
        """Alias: the server stopped materializing at its event cap."""
        return self.too_many_events

    @property
    def aggregates_sampled(self) -> bool:
        """Aggregates cover only the first ``server_event_cap`` matches."""
        return self.too_many_events

    def aggregation_for(self, name: str) -> Optional[UdmFieldAggregation]:
        """Returns the aggregation for one field path, or None."""
        for agg in self.field_aggregations:
            if agg.field == name:
                return agg
        return None


@dataclass
class SearchRequest:
    query: str
    start_time: str
    end_time: str
    receive_limit: int = 10000
    batch_size: int = 2000
    customer_id: Optional[str] = None
    project_id: Optional[str] = None
    location: Optional[str] = None
    # Server-side result materialization budget (maps to eventList.maxReturnedEvents).
    #
    # DISTINCT from `receive_limit`, which is the CLIENT-side cap on delivered events.
    # SecOps `legacyFetchUdmSearchView` uses `maxReturnedEvents` to size the whole
    # result set that also feeds prevalence/aggregation/AI-overview assembly; driving
    # it to very small values (e.g. receive_limit=1) starves the event list and can
    # yield zero events for a query that otherwise has matches. When None, the search
    # workflow derives a floored budget (see MATERIALIZE_BUDGET_FLOOR in
    # search_udm.py). The client-side loop still trims to `receive_limit`, so raising
    materialize_budget: Optional[int] = None
    limit: Optional[int] = None
    dialect: Optional[str] = None
    user_sql: Optional[str] = None
    # Search-view options (previously hardcoded in the adapter).
    case_insensitive: bool = True
    # The SDK never parsed aiOverview, so generating it was pure cost; off by default.
    generate_ai_overview: bool = False
    max_values_per_field: int = 60
    # Ask the server for detections (1000) and 15-min prevalence. Neither is
    # parsed by search_udm; set both False for a lean, cheaper request.
    include_detections: bool = True
    include_prevalence: bool = True
    # Field paths to keep in session.search_stats.field_aggregations
    # (None = every field the server returned).
    aggregation_fields: Optional[List[str]] = None

    def __post_init__(self):
        if self.limit is not None:
            self.receive_limit = self.limit
        else:
            self.limit = self.receive_limit


@dataclass
class SearchSession:
    session_id: Optional[str] = None
    request: Optional[SearchRequest] = None
    lifecycle: LifecycleState = LifecycleState.VALIDATING
    completeness: CompletenessState = CompletenessState.EMPTY
    received_count: int = 0
    next_index: int = 1
    more_data_available: bool = True
    events: List[Union[UDMEvent, Dict[str, Any]]] = field(default_factory=list)
    error: Optional[str] = None
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: Optional[datetime] = None
    # Totals, timelines and field aggregations from the search view (None until
    # the first batch carrying them arrives).
    search_stats: Optional[UdmSearchStats] = None
    # Duplicate events dropped across streamed chunks / batches (same metadata.id).
    duplicates_dropped: int = 0
    # Transient-error retries (429/5xx/network) the adapter performed for this
    # session: [{"status", "attempt", "sleep_s", "path", "at"}].
    api_retries: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def results(self) -> List[Union[UDMEvent, Dict[str, Any]]]:
        """Alias for events."""
        return self.events

    @property
    def rows(self) -> List[Union[UDMEvent, Dict[str, Any]]]:
        """Alias for events."""
        return self.events

    @property
    def total_matched(self) -> Optional[int]:
        """Server match count (capped at UDM_SEARCH_SERVER_EVENT_CAP; see too_many_events)."""
        return self.search_stats.total_matched if self.search_stats else None

    @property
    def available_count(self) -> Optional[int]:
        """Events the server materialized and can page (availableResultCount)."""
        return self.search_stats.available_count if self.search_stats else None

    @property
    def too_many_events(self) -> bool:
        return bool(self.search_stats and self.search_stats.too_many_events)

    @property
    def capped(self) -> bool:
        """True when the server hit its event cap; more events match than it returns."""
        return self.too_many_events

    @property
    def succeeded(self) -> bool:
        """True only when the search completed.

        A FAILED session (for example a UDM syntax error such as single-quoted
        string literals) has zero events and the reason in ``error``. Check this
        before treating an empty result as "no matching telemetry".
        """
        return self.lifecycle == LifecycleState.COMPLETED

    def raise_for_failure(self) -> "SearchSession":
        """Raises RuntimeError if this search session ended in LifecycleState.FAILED."""
        if self.lifecycle == LifecycleState.FAILED:
            detail = self.error or f"UDM search session {self.session_id or ''} failed".strip()
            raise RuntimeError(detail)
        return self

    @property
    def aggregates_sampled(self) -> bool:
        """True when timelines/field aggregations cover only the first capped events."""
        return self.too_many_events

    @property
    def timeline(self) -> List[UdmTimelineBucket]:
        return self.search_stats.timeline if self.search_stats else []

    @property
    def activity_timeline(self) -> List[UdmTimelineBucket]:
        return self.search_stats.activity_timeline if self.search_stats else []

    @property
    def field_aggregations(self) -> List[UdmFieldAggregation]:
        return self.search_stats.field_aggregations if self.search_stats else []


@dataclass
class StatsColumnMetadata:
    """Metadata describing a column in a UDM Stats Search result."""

    column: str = ""
    field_path: str = ""
    function_name_used: Optional[str] = None
    data_type: str = "STRING"


@dataclass
class StatsColumn:
    """A single columnar result array from a UDM Stats Search operation."""

    column: str
    values: List[Any] = field(default_factory=list)
    filterable: bool = False
    filter_expression: Optional[str] = None
    column_metadata: Optional[StatsColumnMetadata] = None


@dataclass
class StatsValueCount:
    """Value breakdown and event counts within a stats field aggregation."""

    value: Any = None
    event_count: int = 0
    baseline_event_count: int = 0


@dataclass
class StatsFieldAggregation:
    """Field-level event count and value distribution aggregation."""

    field_name: str
    baseline_event_count: int = 0
    event_count: int = 0
    value_count: int = 0
    all_values: List[StatsValueCount] = field(default_factory=list)


@dataclass
class StatsSearchResult(UniversalBatchMixin):
    """Normalized result of a UDM Stats Search operation with columnar and record views."""

    columns: List[StatsColumn] = field(default_factory=list)
    rows: List[Dict[str, Any]] = field(default_factory=list)
    total_results: int = 0
    filtered_result_count: int = 0
    data_query_expression: str = ""
    aggregations: List[StatsFieldAggregation] = field(default_factory=list)
    progress: float = 1.0
    complete: bool = True
    operation_id: Optional[str] = None
    raw_response: Optional[Union[Dict[str, Any], List[Any]]] = None  # stream responses may be arrays
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def items(self) -> List[Dict[str, Any]]:
        """UniversalBatchMixin support: returns list of row dicts."""
        return self.rows

    def dedup_rows(self) -> List[Dict[str, Any]]:
        """Returns row records with duplicate rows removed while preserving order."""
        seen = set()
        deduped: List[Dict[str, Any]] = []
        for r in self.rows:
            key = tuple((k, str(v)) for k, v in sorted(r.items()))
            if key not in seen:
                seen.add(key)
                deduped.append(r)
        return deduped

    def to_records(self, dedup: bool = False) -> List[Dict[str, Any]]:
        """Returns row records as a list of column-to-value dictionaries."""
        if dedup:
            return self.dedup_rows()
        return self.rows

    def column_names(self) -> List[str]:
        """Returns list of column names in output order."""
        return [col.column for col in self.columns]


@dataclass
class DashboardQueryResult(UniversalBatchMixin):
    """Normalized result of a dashboard query execution with both column and row views.
    
    Dashboard queries return column-oriented data from the SecOps API. This class
    normalizes the response into an easy-to-use row-oriented format while preserving
    access to column metadata and raw responses.
    
    Example:
        >>> result = adapter.execute_dashboard_query(query_name)
        >>> print(f"{result.row_count} rows × {result.column_count} columns")
        >>> for row in result.rows:
        >>>     print(row['timestamp'], row['total_bytes_ingested'])
        >>> timestamps = result.column_values('timestamp')
    """
    
    # Required fields (no defaults)
    query_name: str
    dialect: str
    data_sources: List[str]
    time_window: Dict[str, str]
    columns: List[str]
    rows: List[Dict[str, Any]]
    total_rows: int
    
    # Optional fields (with defaults) - MUST come after required fields
    last_cache_refreshed_time: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    # The API has no "more rows" flag. Callers that control the query's row
    # limit set these: ask for limit+1 rows, keep `limit`, and mark truncated.
    # None means unknown (the query's limit was not set by the SDK).
    requested_limit: Optional[int] = None
    truncated: Optional[bool] = None
    
    @property
    def items(self) -> List[Dict[str, Any]]:
        """UniversalBatchMixin support: returns list of row dicts."""
        return self.rows
    
    def column_values(self, column_name: str) -> List[Any]:
        """Extract all values for a specific column.
        
        Args:
            column_name: Name of the column to extract.
            
        Returns:
            List of values for the specified column across all rows.
        """
        return [row.get(column_name) for row in self.rows if column_name in row]
    
    def to_records(self) -> List[Dict[str, Any]]:
        """Returns row records as a list of column-to-value dictionaries.
        
        Returns:
            List of dictionaries, one per row, with column names as keys.
        """
        return self.rows
    
    def column_names(self) -> List[str]:
        """Returns list of column names in output order.
        
        Returns:
            List of column name strings.
        """
        return self.columns
    
    @property
    def row_count(self) -> int:
        """Number of result rows."""
        return len(self.rows)
    
    @property
    def column_count(self) -> int:
        """Number of result columns."""
        return len(self.columns)


@dataclass
class UdmAggregateRow:
    """One cell of an aggregate_udm grid.

    ``dims`` maps each group_by field path to its value (None when the event had
    no value). ``bucket`` is the UTC start of the time bucket when a
    ``time_bucket`` was requested. ``count`` is the event count, or the number
    of distinct ``distinct_field`` values for ``metric="count_distinct"``.
    """

    dims: Dict[str, Optional[str]] = field(default_factory=dict)
    bucket: Optional[datetime] = None
    count: int = 0


@dataclass
class UdmAggregateResult:
    """Grid returned by aggregate_udm (one synchronous dashboard SQL query)."""

    dimensions: List[str] = field(default_factory=list)
    rows: List[UdmAggregateRow] = field(default_factory=list)
    # True when the server had more than `limit` rows (the SDK asks for limit+1).
    truncated: bool = False
    limit: int = 0
    metric: str = "count"
    distinct_field: Optional[str] = None
    time_bucket: Optional[str] = None
    filter: str = ""
    query_text: str = ""
    dialect: str = "SQL"
    time_window: Dict[str, str] = field(default_factory=dict)
    elapsed_s: float = 0.0
    last_cache_refreshed_time: Optional[str] = None
    api_retries: List[Dict[str, Any]] = field(default_factory=list)
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def total_count(self) -> int:
        """Sum of row counts (per-value semantics for repeated fields; see aggregate_udm)."""
        return sum(r.count for r in self.rows)


@dataclass
class UdmFieldValueMatch:
    """One match from ``:findUdmFieldValues`` (a field path holding a matching value)."""

    field_path: str
    value: str
    ingestion_time: Optional[datetime] = None
    match_start: int = 0
    match_end: int = 0


@dataclass
class UdmFieldValueMatches:
    """Result of find_udm_field_values."""

    query: str
    matches: List[UdmFieldValueMatch] = field(default_factory=list)
    has_more: bool = False
    next_page_token: Optional[str] = None
    field_match_regex: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class UdmQueryTranslation:
    """Result of translate_udm_query (natural language -> UDM search query)."""

    text: str
    query: str
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def time_range(self) -> Optional[Tuple[datetime, datetime]]:
        if self.start_time and self.end_time:
            return (self.start_time, self.end_time)
        return None


@dataclass
class StatsSearchRequest:
    """Parameters for initiating a UDM Stats Search query."""

    query: str
    start_time: str
    end_time: str
    max_events: int = 10000
    case_insensitive: bool = True
    generate_ai_overview: bool = True
    max_values_per_field: int = 60
    customer_id: Optional[str] = None
    project_id: Optional[str] = None
    location: Optional[str] = None
    dialect: Optional[str] = None
    user_sql: Optional[str] = None
    # Detections / prevalence are never parsed by the stats workflow; set False
    # for a lean request.
    include_detections: bool = True
    include_prevalence: bool = True


@dataclass
class StatsSearchSession:
    """Lifecycle and state management session for a UDM Stats Search operation."""

    session_id: Optional[str] = None
    request: Optional[StatsSearchRequest] = None
    lifecycle: LifecycleState = LifecycleState.VALIDATING
    completeness: CompletenessState = CompletenessState.EMPTY
    result: Optional[StatsSearchResult] = None
    error: Optional[str] = None
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: Optional[datetime] = None

    @property
    def succeeded(self) -> bool:
        """True only when the stats search completed (see SearchSession.succeeded)."""
        return self.lifecycle == LifecycleState.COMPLETED

    def raise_for_failure(self) -> "StatsSearchSession":
        """Raises RuntimeError if this stats search ended in LifecycleState.FAILED."""
        if self.lifecycle == LifecycleState.FAILED:
            raise RuntimeError(self.error or f"UDM stats search {self.session_id or ''} failed".strip())
        return self


@dataclass
class RawLogPayload:
    """Represents the unparsed original raw log associated with an event."""

    raw_text: str
    source_product: str = ""
    log_type: str = ""
    timestamp: Optional[str] = None
    raw_bytes_size: int = 0
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class ProductSourceStat:
    """Represents data volume statistics for an ingested product log source."""
    product_source: str
    data_size_bytes: int = 0


@dataclass
class ProductSourceStatsBatch(UniversalBatchMixin):
    """Represents a collection of product source statistics over an evaluation time window."""
    stats: List[ProductSourceStat] = field(default_factory=list)
    start_time: str = ""
    end_time: str = ""
    total_sources: int = 0

    @property
    def items(self) -> List[ProductSourceStat]:
        """Uniform alias for batch results across all engine domains."""
        return self.stats


@dataclass
class RawLogValidationResult:
    """Represents the syntax validation status and query classification of a raw log query."""
    query_type: str = ""
    is_valid: bool = True
    error_message: Optional[str] = None
    # Server errorPosition {start_line, start_column, end_line, end_column}.
    error_position: Optional[Dict[str, int]] = None


@dataclass
class RawLogSnippet:
    """Represents a matched snippet from a raw log search."""
    id: str
    summary: str = ""
    snippet: str = ""
    log_type: str = ""
    ingestion_time: Optional[str] = None
    # From the match's parsed ``event`` when the server returns one (verified live 2026-12-30:
    # matches are {id, logType, event: {name, udm}} without snippet/summary).
    event_name: Optional[str] = None
    log_type_id: Optional[str] = None


@dataclass
class RawLogSearchResult(UniversalBatchMixin):
    """Represents the paginated results of an enterprise raw log search."""
    matches: List[RawLogSnippet] = field(default_factory=list)
    total_matches: int = 0
    progress: int = 100
    has_more: bool = False
    next_page_token: Optional[Union[str, bool]] = None
    aggregations: Dict[str, Any] = field(default_factory=dict)
    timeline: Dict[str, Any] = field(default_factory=dict)
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    # Query actually sent; ``query_rewritten`` is True when a bare term was wrapped as raw = "...".
    query: str = ""
    query_rewritten: bool = False

    @property
    def items(self) -> List[RawLogSnippet]:
        """Uniform alias for batch results across all engine domains."""
        return self.matches


@dataclass
class EventReference:
    """Stable pointer to a SecOps event for investigation or pivot."""

    event_id: str = ""
    log_token: Optional[str] = None
    structured_event: Optional[Dict[str, Any]] = None
    timestamp: Optional[Union[str, datetime]] = None
    id: Optional[str] = None

    def __post_init__(self):
        if not self.event_id and self.id:
            self.event_id = self.id
        elif self.event_id and not self.id:
            self.id = self.event_id


@dataclass
class InvestigationProvenance:
    """Provenance tracking for investigated event artifacts."""

    provider: str = "google_secops"
    workflow_id: str = "event.investigate"
    event_id: str = ""
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class EventInvestigation:
    """Domain model representing a fully investigated SecOps event."""

    def __init__(
        self,
        event_id: str,
        event: Optional[Dict[str, Any]] = None,
        log_token: Optional[str] = None,
        raw_log: Optional[RawLogPayload] = None,
        provenance: Optional[InvestigationProvenance] = None,
        adapter: Optional[Any] = None,
    ):
        self.event_id = event_id
        self.event = event or {}
        self.log_token = log_token
        self.raw_log = raw_log
        self.provenance = provenance or InvestigationProvenance(event_id=event_id)
        self._adapter = adapter

    @property
    def udm(self) -> Dict[str, Any]:
        """Convenience alias for structured event payload."""
        return self.event

    @property
    def id(self) -> str:
        """Alias for event_id."""
        return self.event_id

    @property
    def event_type(self) -> str:
        """Convenience accessor for UDM event type."""
        return str(self.get_field("metadata.eventType") or self.get_field("metadata.event_type") or "Unknown Event")

    @property
    def product_name(self) -> str:
        """Convenience accessor for product name."""
        return str(self.get_field("metadata.productName") or self.get_field("metadata.product_name") or "Unknown Product")

    def get_field(self, path: str, default: Any = None) -> Any:
        """Retrieves a nested field from the UDM event structure using dot notation (e.g. 'principal.hostname')."""
        curr: Any = self.event
        # Support optional leading "udm." or "event." prefix if requested by callers
        if path.startswith("udm."):
            path = path[4:]
        elif path.startswith("event."):
            path = path[6:]

        parts = path.split(".")
        if (
            isinstance(curr, dict)
            and parts
            and parts[0] not in curr
            and "event" in curr
            and isinstance(curr["event"], dict)
        ):
            curr = curr["event"]

        for part in parts:
            if isinstance(curr, dict):
                if part in curr:
                    curr = curr[part]
                else:
                    camel = _to_camel_case(part)
                    snake = _to_snake_case(part)
                    if camel in curr:
                        curr = curr[camel]
                    elif snake in curr:
                        curr = curr[snake]
                    else:
                        return default
            elif isinstance(curr, list) and part.isdigit() and int(part) < len(curr):
                curr = curr[int(part)]
            else:
                return default
        return curr

    def flatten_fields(self, prefix: str = "") -> Dict[str, Any]:
        """Flattens all nested UDM fields into dot-separated key-value pairs."""
        result: Dict[str, Any] = {}

        def _flatten(obj: Any, current_prefix: str):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    new_key = f"{current_prefix}.{k}" if current_prefix else k
                    _flatten(v, new_key)
            elif isinstance(obj, list):
                for i, v in enumerate(obj):
                    new_key = f"{current_prefix}[{i}]"
                    _flatten(v, new_key)
            else:
                if current_prefix:
                    result[current_prefix] = obj

        _flatten(self.event, prefix)
        return result

    def to_flat_dict(self, prefix: str = "") -> Dict[str, Any]:
        """Alias for flatten_fields()."""
        return self.flatten_fields(prefix)


    def load_raw_log(self) -> RawLogPayload:
        """Loads and caches the raw log on demand via the adapter."""
        if self.raw_log is not None:
            return self.raw_log

        if not self._adapter:
            raise RuntimeError("Cannot load raw log: no adapter configured on EventInvestigation session.")

        payload = self._adapter.get_raw_log(event_id=self.event_id, log_token=self.log_token)
        self.raw_log = payload
        return payload

    def build_pivot_filter(
        self,
        field_path: str,
        operator: FilterOperator = FilterOperator.EQUALS,
    ) -> FieldFilter:
        """Extracts a field value and produces a typed FieldFilter for query refinement."""
        val = self.get_field(field_path)
        if val is None:
            raise KeyError(f"Field '{field_path}' does not exist in event {self.event_id}")
        return FieldFilter(field_path=field_path, operator=operator, value=val)


@dataclass
class EnterpriseIocMatch:
    """Enterprise-wide IoC match with Mandiant intelligence and asset correlations."""
    artifact_indicator: Dict[str, Any] = field(default_factory=dict)
    sources: List[str] = field(default_factory=list)
    categories: List[str] = field(default_factory=list)
    asset_indicators: List[Dict[str, Any]] = field(default_factory=list)
    ioc_ingest_timestamp: Optional[str] = None
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class EnterpriseIocBatch(UniversalBatchMixin):
    """Batch of enterprise-wide IoC matches."""
    matches: List[EnterpriseIocMatch] = field(default_factory=list)
    total_count: int = 0
    searched_value: str = ""
    value_type: str = ""
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def results(self) -> List[EnterpriseIocMatch]:
        return self.matches


@dataclass
class EntityTimelineInterval:
    start_time: Optional[str] = None
    end_time: Optional[str] = None


@dataclass
class EntitySummaryResult:
    """Entity summary profile including timeline intervals, prevalence, and metadata."""
    entity_id: str
    entity_type: str = ""
    timeline: List[Dict[str, Any]] = field(default_factory=list)
    prevalence: Dict[str, Any] = field(default_factory=dict)
    file_metadata: Dict[str, Any] = field(default_factory=dict)
    entities: List[Dict[str, Any]] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    # ``prevalenceResult``: [{"prevalenceTime", "count"}] (domains and file hashes only).
    prevalence_timeline: List[Dict[str, Any]] = field(default_factory=list)
    prevalence_requested: bool = False
    value_type: Optional[str] = None
    # Earliest start / latest end of the returned entities' ``metadata.interval``.
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None


@dataclass
class EntityInvestigationReport:
    """Composite investigation report across Graph Entities, UDM Events, IoCs, and SOAR Cases."""
    indicator: str
    detected_type: str
    category: str
    entity_graph_events_count: int = 0
    udm_events_count: int = 0
    enterprise_iocs_count: int = 0
    related_cases_count: int = 0
    graph_events: List[Dict[str, Any]] = field(default_factory=list)
    udm_events: List[Dict[str, Any]] = field(default_factory=list)
    ioc_matches: List[EnterpriseIocMatch] = field(default_factory=list)
    related_cases: List[Any] = field(default_factory=list)
    entity_summary: Optional[EntitySummaryResult] = None
    partial: bool = False
    stage_errors: Dict[str, str] = field(default_factory=dict)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
