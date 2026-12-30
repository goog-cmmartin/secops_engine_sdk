"""Google SecOps adapter: UDM search, stats, raw logs, events, entities, IOCs, UDM query assist."""

import base64
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


from secops_engine_sdk.engine.domain import (
    RawLogPayload,
    SearchBatchResult,
    StatsColumn,
    StatsColumnMetadata,
    StatsFieldAggregation,
    StatsSearchResult,
    StatsValueCount,
    UDMEvent,
    ValidationResult,
)
from secops_engine_sdk.adapters._transport import (
    AdapterTransport,
    logger,
    SecOpsApiError,
    UDM_SEARCH_QUERY_TYPES,
    parse_validate_query_response,
    _udm_event_id,
    _select_final_stream_chunk,
    _stream_operations,
    _SEARCH_STATS_EXCLUDED_KEYS,
)



_LOG_TYPE_ID_RE = re.compile(r"^[A-Z0-9_]+$")


def raw_log_type_snapshot_query(log_types: Optional[List[str]]) -> str:
    """Builds the ``snapshotQuery`` log-type filter for ``:searchRawLogs`` ("" for none)."""
    names: List[str] = []
    for raw in log_types or []:
        name = str(raw).strip()
        if not name:
            continue
        if "/logTypes/" in name:
            name = name.split("/logTypes/", 1)[1].split("/", 1)[0]
        name = name.upper()
        if not _LOG_TYPE_ID_RE.match(name):
            raise ValueError(f"Invalid log type {raw!r}: expected a log type ID such as WORKSPACE_ACTIVITY.")
        if name not in names:
            names.append(name)
    return " OR ".join(f'log_type = "{n}"' for n in names)


class SearchApi(AdapterTransport):
    """UDM search, stats, raw logs, events, entities, IOCs, UDM query assist."""

    def validate_query(self, query: str, dialect: Optional[str] = None) -> ValidationResult:
        """Translates query.validate domain operation to :validateQuery API.

        The dialect is picked from the query when not given (pipe syntax or ``FROM`` ->
        SQL, else UDM search). Returns ``valid=False`` only for compile errors reported by
        the server. HTTP failures (network, auth, 429, 5xx) propagate as exceptions.
        """
        resolved_dialect = dialect
        if not resolved_dialect:
            if isinstance(query, str) and ("|>" in query or query.strip().startswith("FROM ")):
                resolved_dialect = "DIALECT_SQL"
            else:
                resolved_dialect = "DIALECT_UDM_SEARCH"
        elif resolved_dialect.lower() in ("udm", "dialect_udm_search"):
            resolved_dialect = "DIALECT_UDM_SEARCH"
        elif resolved_dialect.lower() in ("sql", "dialect_sql"):
            resolved_dialect = "DIALECT_SQL"
        elif resolved_dialect.lower() in ("stats", "dialect_stats"):
            resolved_dialect = "DIALECT_STATS"

        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}:validateQuery"
        params = {
            "dialect": resolved_dialect,
            "allowUnreplacedPlaceholders": "false",
            "rawQuery": query,
        }
        res = self._request("GET", path, params=params)
        return parse_validate_query_response(res, dialect=resolved_dialect, accepted_types=UDM_SEARCH_QUERY_TYPES)

    def start_search(
        self,
        query: str,
        start_time: str,
        end_time: str,
        max_events: int = 10000,
        dialect: Optional[str] = None,
        user_sql: Optional[str] = None,
        case_insensitive: bool = True,
        generate_ai_overview: bool = True,
        max_values_per_field: int = 60,
        include_detections: bool = True,
        include_prevalence: bool = True,
    ) -> str:
        """Translates search.start domain operation to legacyFetchUdmSearchView API.

        The option defaults reproduce the body this method always sent before
        they were parameters. ``include_detections=False`` /
        ``include_prevalence=False`` / ``generate_ai_overview=False`` drop the
        detection list (1000), 15-min prevalence and the AI overview from the
        request (verified live 2026-10-10: the lean body still returns events,
        totals, timelines and field aggregations).

        Returns normalized operation_id.
        """
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/legacy:legacyFetchUdmSearchView"
        body: Dict[str, Any] = {
            "baselineQuery": query,
            "baselineTimeRange": {
                "startTime": start_time,
                "endTime": end_time,
            },
            "snapshotQuery": None,
            "eventList": {"maxReturnedEvents": max_events},
            "fieldAggregations": {"maxValuesPerField": max_values_per_field},
            "caseInsensitive": bool(case_insensitive),
            "generateAiOverview": bool(generate_ai_overview),
            "returnOperationIdOnly": True,
        }
        if user_sql:
            body["userSql"] = user_sql
        elif (
            (dialect and dialect.upper() in ("DIALECT_SQL", "SQL"))
            or (isinstance(query, str) and ("|>" in query or query.strip().startswith("FROM ")))
        ):
            body["userSql"] = query
        if include_detections:
            body["detectionOptions"] = {
                "detectionList": {"maxReturnedDetections": 1000},
                "snapshotQuery": 'feedback_summary.status != "CLOSED"',
                "fieldAggregations": {"maxValuesPerField": max_values_per_field},
                "fetchNonAlertingDetections": True,
            }
        if include_prevalence:
            body["prevalence"] = {
                "bucketSize": {"resolutionInSeconds": 900},
                "getPrevalence": True,
            }

        res = self._request("POST", path, body=body)
        # Observed response: [{"operation": "projects/.../operations/s-udm-..."}]
        if isinstance(res, list) and len(res) > 0 and "operation" in res[0]:
            return res[0]["operation"]
        elif isinstance(res, dict) and "operation" in res:
            return res["operation"]
        elif isinstance(res, dict) and "name" in res:
            return res["name"]
        else:
            raise RuntimeError(f"Unexpected start_search response shape: {res}")

    def get_events(
        self,
        operation_id: str,
        start_index: int,
        batch_size: int = 2000,
    ) -> SearchBatchResult:
        """Translates search.events domain operation to :streamSearch API.

        Returns normalized SearchBatchResult.
        """
        # operation_id is full path or relative operation ID
        op_res = self._resolve_instance_resource(operation_id, "operations", use_project_number=True)
        path = f"/v1alpha/{op_res}:streamSearch"

        end_index = start_index + batch_size - 1
        params = {
            "eventIndexStart": start_index,
            "eventIndexEnd": end_index,
            "pageRequest": "false",
            "paginationEnabled": "true",
        }

        res = self._request("GET", path, params=params)
        ops = _stream_operations(res)
        final = _select_final_stream_chunk(ops, "events")
        resp_obj: Dict[str, Any] = {}
        events_field: Any = []
        if final is not None:
            resp_obj = final.get("response", final) or {}
            events_field = resp_obj.get("events", [])
        flags: Dict[str, Any] = {}
        if isinstance(events_field, dict):
            raw_events = events_field.get("events", []) or []
            flags = {k: v for k, v in events_field.items() if k != "events"}
        elif isinstance(events_field, list):
            raw_events = events_field
        else:
            raw_events = []

        # Dedupe by metadata.id (defence in depth; the final chunk alone is
        # already a full snapshot). Earlier chunks are snapshots of the same
        # page; ids seen only there are appended so nothing is lost if the
        # server ever streams increments instead.
        seen: set = set()
        all_events: List[Any] = []
        dropped = 0
        for ev in raw_events:
            eid = _udm_event_id(ev)
            if eid is not None and eid in seen:
                dropped += 1
                continue
            if eid is not None:
                seen.add(eid)
            all_events.append(ev)
        total_streamed = len(raw_events)
        for op in ops:
            if op is final:
                continue
            ef = (op.get("response", op) or {}).get("events", [])
            chunk_events = ef.get("events", []) if isinstance(ef, dict) else (ef if isinstance(ef, list) else [])
            total_streamed += len(chunk_events or [])
            for ev in chunk_events or []:
                eid = _udm_event_id(ev)
                if eid is None or eid in seen:
                    continue
                if len(all_events) >= batch_size:
                    break
                seen.add(eid)
                all_events.append(ev)
        dropped = max(dropped, total_streamed - len(all_events))

        # Done-ness: the operation finished, or the event list is complete.
        done_flag = final.get("done") if final is not None else None
        complete_flag = flags.get("complete", resp_obj.get("complete"))
        if done_flag is True or complete_flag is True:
            operation_done: Optional[bool] = True
        elif done_flag is False or complete_flag is False or (final is not None and "done" not in final and "name" in final):
            operation_done = False
        else:
            operation_done = None

        available = resp_obj.get("availableResultCount")
        try:
            available_n = int(available) if available is not None else None
        except (TypeError, ValueError):
            available_n = None
        if flags.get("moreDataAvailable") is True or resp_obj.get("moreDataAvailable") is True:
            more_data = True
        elif operation_done is False:
            more_data = True
        else:
            # A full page means the next index range may hold more events,
            # unless the server says fewer are available.
            more_data = len(all_events) >= batch_size and (available_n is None or end_index < available_n)

        stats_raw = {k: v for k, v in resp_obj.items() if k not in _SEARCH_STATS_EXCLUDED_KEYS}
        if flags:
            stats_raw["eventListFlags"] = flags

        wrapped_events = [UDMEvent(e) if isinstance(e, dict) and not isinstance(e, UDMEvent) else e for e in all_events]

        return SearchBatchResult(
            events=wrapped_events,
            provider_event_count=len(all_events),
            emitted_event_count=len(all_events),
            more_data_available=more_data,
            provider="google_secops",
            workflow_id="search.udm",
            operation_id=operation_id,
            requested_start_index=start_index,
            requested_end_index=end_index,
            returned_start_index=start_index,
            returned_end_index=start_index + len(all_events) - 1 if all_events else start_index,
            retrieved_at=datetime.now(timezone.utc),
            raw_response=res if isinstance(res, (dict, list)) else None,
            search_stats_raw=stats_raw or None,
            operation_done=operation_done,
            duplicates_dropped=dropped,
        )

    def get_stats(
        self,
        operation_id: str,
        start_index: int = 1,
        batch_size: int = 2000,
    ) -> StatsSearchResult:
        """Translates search.udm.stats operation to :streamSearch API and parses stats payload.

        Returns normalized StatsSearchResult.
        """
        op_res = self._resolve_instance_resource(operation_id, "operations", use_project_number=True)
        path = f"/v1alpha/{op_res}:streamSearch"

        end_index = start_index + batch_size - 1
        params = {
            "eventIndexStart": start_index,
            "eventIndexEnd": end_index,
            "pageRequest": "false",
            "paginationEnabled": "true",
        }

        res = self._request("GET", path, params=params)

        def _extract_val(v_obj: Any) -> Any:
            if not isinstance(v_obj, dict):
                return v_obj
            if "value" in v_obj:
                v_obj = v_obj["value"]
            if not isinstance(v_obj, dict):
                return v_obj
            if "stringVal" in v_obj:
                return v_obj["stringVal"]
            if "stringValue" in v_obj:
                return v_obj["stringValue"]
            if "int64Val" in v_obj:
                try:
                    return int(v_obj["int64Val"])
                except (ValueError, TypeError):
                    return v_obj["int64Val"]
            if "int64Value" in v_obj:
                try:
                    return int(v_obj["int64Value"])
                except (ValueError, TypeError):
                    return v_obj["int64Value"]
            if "doubleVal" in v_obj:
                try:
                    return float(v_obj["doubleVal"])
                except (ValueError, TypeError):
                    return v_obj["doubleVal"]
            if "doubleValue" in v_obj:
                try:
                    return float(v_obj["doubleValue"])
                except (ValueError, TypeError):
                    return v_obj["doubleValue"]
            if "boolVal" in v_obj:
                return bool(v_obj["boolVal"])
            if "boolValue" in v_obj:
                return bool(v_obj["boolValue"])
            if "timestampVal" in v_obj:
                return v_obj["timestampVal"]
            if "timestampValue" in v_obj:
                return v_obj["timestampValue"]
            if len(v_obj) == 1:
                return next(iter(v_obj.values()))
            return v_obj

        columns: List[StatsColumn] = []
        aggregations: List[StatsFieldAggregation] = []
        total_results = 0
        filtered_result_count = 0
        data_query_expr = ""
        progress = 1.0
        complete = True

        # Only the authoritative chunk: the stream repeats cumulative snapshots,
        # and extending columns across them duplicated every row (observed
        # live: 490 rows for totalResults=245).
        stream_ops = _stream_operations(res)
        final_op = _select_final_stream_chunk(stream_ops, "stats")
        items = [final_op] if final_op is not None else []
        for item in items:
            op_obj = item.get("operation", item) if isinstance(item, dict) else {}
            if "error" in op_obj:
                err = op_obj["error"]
                err_code = err.get("code", "UNKNOWN")
                err_msg = err.get("message", str(err))
                raise RuntimeError(f"Google SecOps Operation Error [{err_code}]: {err_msg}")

            metadata = op_obj.get("metadata", {})
            done = op_obj.get("done", False)
            resp_obj = op_obj.get("response", op_obj)

            progress = metadata.get("progress", resp_obj.get("progress", 1.0 if done else 0.0))
            complete = resp_obj.get("complete", done)

            stats_data = resp_obj.get("stats", {})
            if stats_data:
                data_query_expr = stats_data.get("dataQueryExpression", data_query_expr)
                total_results = stats_data.get("totalResults", total_results)
                filtered_result_count = stats_data.get("filteredResultCount", filtered_result_count)

                # Parse columnar results
                raw_results = stats_data.get("results", [])
                for r in raw_results:
                    col_name = r.get("column", "")
                    filterable = r.get("filterable", False)
                    filter_expr = r.get("filterExpression")
                    meta_raw = r.get("columnMetadata", {})
                    col_meta = StatsColumnMetadata(
                        column=meta_raw.get("column", col_name),
                        field_path=meta_raw.get("fieldPath", ""),
                        function_name_used=meta_raw.get("functionNameUsed"),
                        data_type=meta_raw.get("dataType", "STRING"),
                    ) if meta_raw else None

                    vals_raw = r.get("values", [])
                    extracted_vals = [_extract_val(v) for v in vals_raw]

                    # Find or update column in columns list
                    existing_col = next((c for c in columns if c.column == col_name), None)
                    if existing_col:
                        existing_col.values.extend(extracted_vals)
                    else:
                        columns.append(
                            StatsColumn(
                                column=col_name,
                                values=extracted_vals,
                                filterable=filterable,
                                filter_expression=filter_expr,
                                column_metadata=col_meta,
                            )
                        )

            # Parse statsResultAggregation
            raw_agg = resp_obj.get("statsResultAggregation", {})
            if raw_agg and "fields" in raw_agg:
                for f in raw_agg["fields"]:
                    fname = f.get("fieldName", "")
                    b_count = f.get("baselineEventCount", 0)
                    e_count = f.get("eventCount", 0)
                    v_count = f.get("valueCount", 0)
                    vals = []
                    for v in f.get("allValues", []):
                        raw_v = _extract_val(v.get("value"))
                        vals.append(
                            StatsValueCount(
                                value=raw_v,
                                event_count=v.get("eventCount", 0),
                                baseline_event_count=v.get("baselineEventCount", 0),
                            )
                        )
                    aggregations.append(
                        StatsFieldAggregation(
                            field_name=fname,
                            baseline_event_count=b_count,
                            event_count=e_count,
                            value_count=v_count,
                            all_values=vals,
                        )
                    )

        # Assemble row records from columns
        rows: List[Dict[str, Any]] = []
        if columns:
            max_rows = max(len(c.values) for c in columns)
            if total_results == 0:
                total_results = max_rows
            for i in range(max_rows):
                row_dict: Dict[str, Any] = {}
                for col in columns:
                    row_dict[col.column] = col.values[i] if i < len(col.values) else None
                rows.append(row_dict)

        return StatsSearchResult(
            columns=columns,
            rows=rows,
            total_results=total_results,
            filtered_result_count=filtered_result_count,
            data_query_expression=data_query_expr,
            aggregations=aggregations,
            progress=progress,
            complete=complete,
            operation_id=operation_id,
            raw_response=res if isinstance(res, (dict, list)) else None,
            retrieved_at=datetime.now(timezone.utc),
        )

    def cancel_operation(self, operation_id: str) -> None:
        """Translates search.cancel domain operation to :cancel API."""
        op_res = self._resolve_instance_resource(operation_id, "operations", use_project_number=True)
        path = f"/v1alpha/{op_res}:cancel"

        try:
            self._request("POST", path, body={})
        except SecOpsApiError as e:
            msg_lower = (e.api_message or "").lower()
            if (
                e.status == 404
                or "already finished" in msg_lower
                or (e.status == 400 and "/operations/s-udm-" in op_res and "parsing operation id" in msg_lower)
            ):
                logger.debug("Server-side LRO cancel skipped for %s: %s", op_res, e)
                return
            logger.warning("Error cancelling operation %s: %s", operation_id, e)
            raise

    def fetch_enriched_event(self, event_id: str) -> Dict[str, Any]:
        """Fetches full enriched UDM event by event ID from Google SecOps."""
        if not isinstance(event_id, str) or not event_id or any(
            c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in event_id
        ):
            raise ValueError(f"Invalid event_id '{event_id}': whitespace and control characters are forbidden.")
        # Event IDs are standard base64 (may contain '+' and '/'). Convert to RFC 4648 section 5
        # URL-safe unpadded base64 first, then require that alphabet, which also rules out
        # path or query injection ('?', '#', '..', '%').
        b64url_id = event_id.rstrip("=").replace("+", "-").replace("/", "_")
        if not re.fullmatch(r"[A-Za-z0-9_-]+", b64url_id):
            raise ValueError(f"Invalid event_id '{event_id}': expected a base64 event identifier.")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/events/{b64url_id}:fetchEnrichedEvent"
        res = self._expect_dict(self._request("GET", path), "fetch_enriched_event")
        if "udm" in res and isinstance(res["udm"], dict):
            return res["udm"]
        return res

    def get_raw_log(self, event_id: str, log_token: Optional[str] = None) -> RawLogPayload:
        """Fetches and decodes the unparsed raw log associated with an event ID."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/legacy:legacyFindRawLogs"
        params: Dict[str, Any] = {
            "ids": event_id,
            "caseSensitive": "false",
            "maxResponseByteSize": 300000000,
            "query": "",
            "regexSearch": "false",
        }
        if log_token:
            params["batchToken"] = log_token

        res = self._request("GET", path, params=params)
        raw_logs_group = res.get("rawLogs", [])
        if not raw_logs_group:
            raise RuntimeError(f"No raw log found for event ID: {event_id}")

        first_entry = raw_logs_group[0]
        inner_entries = first_entry.get("rawLogs", [first_entry])
        if not inner_entries:
            raise RuntimeError(f"Empty raw logs payload returned for event ID: {event_id}")

        entry = inner_entries[0]
        log_bytes_b64 = entry.get("logBytes", "")
        if log_bytes_b64:
            decoded_text = base64.b64decode(log_bytes_b64).decode("utf-8", errors="replace")
        else:
            decoded_text = ""

        return RawLogPayload(
            raw_text=decoded_text,
            source_product=entry.get("sourceProduct", ""),
            log_type=entry.get("type", ""),
            timestamp=entry.get("timestamp"),
            raw_bytes_size=len(decoded_text.encode("utf-8")),
            retrieved_at=datetime.now(timezone.utc),
        )

    def query_product_source_stats(
        self,
        start_time: str,
        end_time: str,
    ) -> Dict[str, Any]:
        """Queries product source statistics and ingested data sizes across the evaluation window."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}:queryProductSourceStats"
        params = {
            "timeRange.startTime": start_time,
            "timeRange.endTime": end_time,
        }
        res = self._request("GET", path, params=params)
        return self._expect_dict(res, "query_product_source_stats")

    def validate_raw_log_query(
        self,
        raw_query: str,
        allow_unreplaced_placeholders: bool = False,
    ) -> Dict[str, Any]:
        """Validates raw log query syntax against Chronicle query engine.

        Dialect: ``DIALECT_UDM_SEARCH`` is correct for raw log search. Verified
        live 2026-10-10: ``raw = "sshd"`` validates as
        ``QUERY_TYPE_RAW_LOG_QUERY`` under this dialect, while a bare ``sshd``
        or ``"sshd"`` is rejected both here and by ``:searchRawLogs`` itself
        (HTTP 400). ``DIALECT_LEGACY`` rejects both forms. The validateQuery
        Dialect enum has no raw-log value.
        """
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}:validateQuery"
        params = {
            "allowUnreplacedPlaceholders": "true" if allow_unreplaced_placeholders else "false",
            "dialect": "DIALECT_UDM_SEARCH",
            "rawQuery": raw_query,
        }
        res = self._request("GET", path, params=params)
        return self._expect_dict(res, "validate_raw_log_query")

    def search_raw_logs(
        self,
        query: str,
        start_time: str,
        end_time: str,
        log_types: Optional[List[str]] = None,
        case_sensitive: bool = False,
        max_aggregations: int = 60,
        page_size: int = 1000,
    ) -> List[Dict[str, Any]]:
        """Executes raw log search across ingested unparsed or unnormalized logs.

        Log-type filtering goes in ``snapshotQuery`` as ``log_type = "NAME"`` (OR-joined).
        Verified live 2026-12-30: the ``logTypes`` request field is accepted as LogType
        objects but does not filter (and plain strings return 400), while the snapshot
        filter returns only the requested types. Names must be uppercase log type IDs
        (lowercase returns 400); ``.../logTypes/<NAME>`` resource names are reduced to NAME.
        """
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}:searchRawLogs"
        body = {
            "baselineQuery": query,
            "baselineTimeRange": {"startTime": start_time, "endTime": end_time},
            "snapshotQuery": raw_log_type_snapshot_query(log_types),
            "caseSensitive": case_sensitive,
            "logTypes": [],
            "maxAggregationsPerField": max_aggregations,
            "pageSize": page_size,
        }
        res = self._request("POST", path, body=body)
        if isinstance(res, list):
            return [x for x in res if isinstance(x, dict)]
        if isinstance(res, dict):
            return [res] if res else []
        raise RuntimeError(
            f"Unexpected search_raw_logs response shape: expected list or dict, got {type(res).__name__}"
        )

    def search_enterprise_iocs(
        self,
        value: str,
        value_type: str,
        start_time: str,
        end_time: str,
        max_matches: int = 10000,
        add_mandiant_attributes: bool = True,
    ) -> Dict[str, Any]:
        """Searches enterprise-wide IoC matches and Mandiant threat intel for an indicator."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/legacy:legacySearchEnterpriseWideIoCs"
        params: Dict[str, Any] = {
            "fieldAndValue.value": value,
            "fieldAndValue.valueType": value_type,
            "timestampRange.startTime": start_time,
            "timestampRange.endTime": end_time,
            "maxMatchesToReturn": max_matches,
            "addMandiantAttributes": "true" if add_mandiant_attributes else "false",
        }
        return self._request("GET", path, params=params)

    def summarize_entity(
        self,
        entity_id: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        return_alerts: bool = False,
        return_prevalence: bool = True,
        include_all_udm_event_types: bool = True,
        field_value: Optional[str] = None,
        value_type: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Summarizes entity metadata, timeline intervals, and prevalence.

        Look up by ``entity_id`` or by ``field_value`` + ``value_type`` (a
        FieldAndValue.ValueType such as ``HOSTNAME`` or ``ASSET_IP_ADDRESS``;
        ``IP``/``IP_ADDRESS`` are rejected). Verified live 2026-12-30:
        ``returnPrevalence=true`` is rejected (400) for IP, hostname, username and
        email values and for ASSET/USER entity IDs; the workflow picks it per type.
        """
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}:summarizeEntity"
        params: Dict[str, Any] = {
            "returnAlerts": "true" if return_alerts else "false",
            "returnPrevalence": "true" if return_prevalence else "false",
            "includeAllUdmEventTypesForFirstLastSeen": "true" if include_all_udm_event_types else "false",
        }
        if entity_id:
            params["entityId"] = entity_id.split("/")[-1]
        elif field_value and value_type:
            params["fieldAndValue.value"] = field_value
            params["fieldAndValue.valueType"] = value_type
        else:
            raise ValueError("summarize_entity needs entity_id, or field_value and value_type.")
        if start_time:
            params["timeRange.startTime"] = start_time
        if end_time:
            params["timeRange.endTime"] = end_time
        return self._request("GET", path, params=params)

    def find_udm_field_values(
        self,
        query: str,
        page_size: int = 20,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """``GET :findUdmFieldValues``: UDM field paths whose recent values match ``query``.

        Read-only (verified live 2026-10-10, 1.3 s). Response:
        ``{valueMatches: [{fieldPath, value, ingestionTime, matchStart?, matchEnd}],
        fieldMatchRegex, nextPageToken, hasMoreMatches}``.
        """
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}:findUdmFieldValues"
        params: Dict[str, Any] = {"query": query, "pageSize": int(page_size)}
        if page_token:
            params["pageToken"] = page_token
        res = self._request("GET", path, params=params)
        if not isinstance(res, dict):
            raise RuntimeError(f"Unexpected :findUdmFieldValues response shape: {type(res).__name__}")
        return res

    def translate_udm_query(self, text: str) -> Dict[str, Any]:
        """``POST :translateUdmQuery {text}``: natural language -> UDM search query.

        Read-only (no tenant state is written; verified live 2026-10-10, 3.5-4.2 s).
        Response: ``{query, timeRange?: {startTime, endTime}}``; ``timeRange`` is
        omitted when the text names no time window.
        """
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}:translateUdmQuery"
        res = self._request("POST", path, body={"text": text})
        if not isinstance(res, dict):
            raise RuntimeError(f"Unexpected :translateUdmQuery response shape: {type(res).__name__}")
        return res
