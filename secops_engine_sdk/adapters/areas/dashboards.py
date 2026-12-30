"""Google SecOps adapter: Native dashboards, charts, and dashboard queries."""

from typing import Any, Dict, List, Optional


from secops_engine_sdk.engine.domain import (
    DashboardQueryResult,
    ValidationResult,
)
from secops_engine_sdk.adapters._transport import (
    AdapterTransport,
    SecOpsApiError,
    STATS_QUERY_TYPES,
    parse_validate_query_response,
)


class DashboardsApi(AdapterTransport):
    """Native dashboards, charts, and dashboard queries."""

    # ==========================================
    # Milestone 5.9: Native Dashboards Adapters
    # ==========================================

    def list_native_dashboards(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists native dashboards configured in Google SecOps."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/nativeDashboards"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        res = self._request("GET", path, params=params)
        return self._expect_dict(res, "list_native_dashboards")

    def get_native_dashboard(self, dashboard_id: str) -> Dict[str, Any]:
        """Retrieves complete definition of a native dashboard."""
        clean_id = self._encode_segment(dashboard_id, "dashboard_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/nativeDashboards/{clean_id}"
        res = self._request("GET", path)
        return self._expect_dict(res, "get_native_dashboard")

    def batch_get_dashboard_charts(self, chart_names: List[str]) -> Dict[str, Any]:
        """Retrieves multiple dashboard charts in a single batch request."""
        if not chart_names:
            return {"dashboardCharts": []}
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/dashboardCharts:batchGet"
        params = [("names", name) for name in chart_names]
        res = self._request("GET", path, params=params)
        return self._expect_dict(res, "batch_get_dashboard_charts")

    def get_dashboard_chart(self, chart_id: str) -> Dict[str, Any]:
        """Retrieves a single DashboardChart resource by ID or resource name."""
        raw_id = self._validate_segment(chart_id, "chart_id")
        clean_id = self._encode_segment(chart_id, "chart_id")
        full_name = f"projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/dashboardCharts/{raw_id}"
        try:
            path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/dashboardCharts/{clean_id}"
            res = self._expect_dict(self._request("GET", path), "get_dashboard_chart")
            if res.get("name"):
                return res
        except SecOpsApiError as api_err:
            if api_err.status not in (400, 404, 405, 501):
                raise
        batch_res = self.batch_get_dashboard_charts([full_name])
        charts = self._expect_list_field(batch_res, "dashboardCharts", "get_dashboard_chart")
        if charts and isinstance(charts[0], dict):
            return charts[0]
        raise SecOpsApiError(404, f"DashboardChart '{raw_id}' not found.")

    def get_dashboard_query(self, query_id: str) -> Dict[str, Any]:
        """Retrieves definition of a dashboard query."""
        clean_id = self._encode_segment(query_id, "query_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/dashboardQueries/{clean_id}"
        res = self._request("GET", path)
        return self._expect_dict(res, "get_dashboard_query")

    def execute_dashboard_query(
        self,
        query_name: Optional[str] = None,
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
        """Executes a dashboard query and returns normalized columnar/row-oriented results.
        
        Dashboard queries return pre-computed analytics from the SecOps Health Hub and
        other telemetry dashboards. This method normalizes the column-oriented API response
        into an easy-to-use row-oriented format.
        
        Supports both pre-configured named query resources (by ID or full resource name)
        and ad-hoc inline query expressions.

        Args:
            query_name: Dashboard query resource name, short ID, or inline query expression.
            query_text: Explicit inline query expression (e.g. YL2 / stats query syntax).
            filters: Optional list of filter dictionaries to apply.
            use_previous_time_range: Whether to use the query's previous time range.
            query_source: Query source context (default: "DASHBOARD").
            time_unit: Relative time unit for inline queries (e.g. "DAY", "HOUR", "MONTH").
            time_value: Relative time value for inline queries (e.g. "1", "24", "7").
            dialect: Query dialect for inline queries (default: "YL2", supports "SQL").
            start_time: Optional absolute start timestamp in RFC3339 format.
            end_time: Optional absolute end timestamp in RFC3339 format.
            clear_cache: Optional boolean to force fresh query execution bypassing cache.
            
        Returns:
            DashboardQueryResult with parsed columns and rows for easy data access.
            
        Example:
            >>> result = adapter.execute_dashboard_query(query_name)
            >>> print(f"{result.row_count} rows × {result.column_count} columns")
            >>> for row in result.rows:
            >>>     print(row['timestamp'], row['total_bytes_ingested'])
        """
        # Determine if query_name is actually an inline query expression
        target_text = query_text
        target_name = query_name

        if target_text is None and target_name is not None:
            stripped = target_name.strip()
            if "\n" in target_name or stripped.startswith("$") or "match:" in target_name or "outcome:" in target_name:
                target_text = target_name
                target_name = None

        if target_text:
            if start_time and end_time:
                input_payload = {
                    "timeWindow": {
                        "startTime": start_time,
                        "endTime": end_time,
                    }
                }
            else:
                input_payload = {
                    "relativeTime": {
                        "timeUnit": time_unit,
                        "startTimeVal": str(time_value),
                    }
                }
            query_payload = {
                "query": target_text,
                "dialect": dialect,
                "input": input_payload,
            }
            query_label = "inline_dashboard_query"
        elif target_name:
            full_query_name = self._resolve_instance_resource(
                target_name, "dashboardQueries", use_project_number=True
            )
            query_payload = {"name": full_query_name}
            query_label = target_name
        else:
            raise ValueError("Either query_name or query_text must be provided to execute_dashboard_query.")

        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/dashboardQueries:execute"
        body = {
            "query": query_payload,
            "filters": filters or [],
            "usePreviousTimeRange": use_previous_time_range,
            "querySource": query_source,
        }
        if clear_cache is not None:
            body["clearCache"] = bool(clear_cache)
        res = self._request("POST", path, body=body)
        
        # Parse column-oriented response into rows
        return self._parse_dashboard_result(res, query_label)

    def _parse_dashboard_result(self, raw_response: Dict[str, Any], query_name: str) -> DashboardQueryResult:
        """Transforms column-oriented dashboard API response into normalized row-oriented format.
        
        The SecOps dashboard query API returns data in a column-oriented structure where
        each column has its own value array with typed values (stringVal, int64Val, etc.).
        This method transposes that structure into row-oriented records for intuitive access.
        
        Args:
            raw_response: Raw API response from dashboardQueries:execute.
            
        Returns:
            DashboardQueryResult with columns list, rows list, and metadata.
            
        Example API Response Structure:
            {
              "results": [
                {"column": "timestamp", "values": [{"value": {"stringVal": "2024-01-01"}}]},
                {"column": "count", "values": [{"value": {"int64Val": 123}}]}
              ],
              "timeWindow": {"startTime": "...", "endTime": "..."},
              "dataSources": ["feed_1"],
              "dialect": "YL2"
            }
        """
        results = raw_response.get('results', [])

        def _extract_dashboard_val(val_obj: Any) -> Any:
            if not isinstance(val_obj, dict):
                return val_obj
            if "stringVal" in val_obj and val_obj["stringVal"] is not None:
                return val_obj["stringVal"]
            if "stringValue" in val_obj and val_obj["stringValue"] is not None:
                return val_obj["stringValue"]
            for int_key in ("int64Val", "int64Value"):
                if int_key in val_obj and val_obj[int_key] is not None:
                    try:
                        return int(val_obj[int_key])
                    except (ValueError, TypeError):
                        return val_obj[int_key]
            for float_key in ("doubleVal", "doubleValue"):
                if float_key in val_obj and val_obj[float_key] is not None:
                    try:
                        return float(val_obj[float_key])
                    except (ValueError, TypeError):
                        return val_obj[float_key]
            for bool_key in ("boolVal", "boolValue"):
                if bool_key in val_obj and val_obj[bool_key] is not None:
                    return bool(val_obj[bool_key])
            for ts_key in ("timestampVal", "timestampValue"):
                if ts_key in val_obj and val_obj[ts_key] is not None:
                    return val_obj[ts_key]
            # GoogleSQL DATE columns are returned as {"dateVal": {"year", "month", "day"}}
            # (observed live 2026-10-09); normalise to ISO "YYYY-MM-DD".
            for date_key in ("dateVal", "dateValue"):
                date_obj = val_obj.get(date_key)
                if isinstance(date_obj, dict) and date_obj.get("year"):
                    return (
                        f"{int(date_obj['year']):04d}-"
                        f"{int(date_obj.get('month') or 0):02d}-"
                        f"{int(date_obj.get('day') or 0):02d}"
                    )
                if isinstance(date_obj, str) and date_obj:
                    return date_obj
            return None

        # Extract column names
        columns = [r.get('column', f'col_{i}') for i, r in enumerate(results)]
        
        # Determine row count (all columns should have same length)
        num_rows = len(results[0].get('values', [])) if results else 0
        
        # Transpose columns to rows
        rows = []
        for row_idx in range(num_rows):
            row = {}
            for col_idx, col_data in enumerate(results):
                col_name = columns[col_idx]
                values = col_data.get('values', [])
                
                if row_idx < len(values):
                    val_container = values[row_idx]
                    val_obj = val_container.get('value', {})
                    if 'list' in val_container and isinstance(val_container['list'], dict):
                        row[col_name] = [
                            _extract_dashboard_val(item.get('value', item) if isinstance(item, dict) and 'value' in item else item)
                            for item in val_container['list'].get('values', [])
                        ]
                    elif 'arrayVal' in val_obj and isinstance(val_obj['arrayVal'], dict):
                        row[col_name] = [
                            _extract_dashboard_val(item.get('value', item) if isinstance(item, dict) and 'value' in item else item)
                            for item in val_obj['arrayVal'].get('values', [])
                        ]
                    else:
                        row[col_name] = _extract_dashboard_val(val_obj)
            
            rows.append(row)
        
        return DashboardQueryResult(
            query_name=query_name,
            dialect=raw_response.get('dialect', 'YL2'),
            data_sources=raw_response.get('dataSources', []),
            time_window=raw_response.get('timeWindow', {}),
            columns=columns,
            rows=rows,
            total_rows=len(rows),
            last_cache_refreshed_time=raw_response.get('lastBackendCacheRefreshedTime'),
            raw=raw_response,
        )

    def create_native_dashboard(
        self,
        display_name: str,
        description: Optional[str] = None,
        dashboard_type: str = "CUSTOM",
        access: str = "DASHBOARD_PUBLIC",
        filters: Optional[List[Dict[str, Any]]] = None,
        charts: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Creates a new Native Dashboard via v1alpha REST API."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/nativeDashboards"
        definition: Dict[str, Any] = {
            "filters": filters if filters is not None else [],
            "charts": charts if charts is not None else [],
        }
        body: Dict[str, Any] = {
            "displayName": display_name,
            "type": dashboard_type,
            "access": access,
            "definition": definition,
        }
        if description is not None:
            body["description"] = description
        res = self._request("POST", path, body=body)
        if isinstance(res, dict):
            return res
        return {}

    def patch_native_dashboard(
        self,
        dashboard_id: str,
        dashboard_payload: Dict[str, Any],
        update_mask: str,
    ) -> Dict[str, Any]:
        """Updates a Native Dashboard's metadata, filters, or chart layouts via PATCH."""
        clean_id = self._encode_segment(dashboard_id, "dashboard_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/nativeDashboards/{clean_id}"
        params: Dict[str, Any] = {"updateMask": update_mask} if update_mask else {}
        res = self._request("PATCH", path, params=params, body=dashboard_payload)
        if isinstance(res, dict):
            return res
        return {}

    def delete_native_dashboard(
        self,
        dashboard_id: str,
    ) -> Dict[str, Any]:
        """Deletes a Native Dashboard by ID or resource name."""
        clean_id = self._encode_segment(dashboard_id, "dashboard_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/nativeDashboards/{clean_id}"
        res = self._request("DELETE", path)
        if isinstance(res, dict):
            return res
        return {}

    def duplicate_native_dashboard(
        self,
        dashboard_id: str,
        display_name: str,
        description: Optional[str] = None,
        dashboard_type: str = "CUSTOM",
    ) -> Dict[str, Any]:
        """Duplicates an existing Native Dashboard under a new display name."""
        clean_id = self._encode_segment(dashboard_id, "dashboard_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/nativeDashboards/{clean_id}:duplicate"
        inner: Dict[str, Any] = {
            "displayName": display_name,
            "type": dashboard_type,
        }
        if description is not None:
            inner["description"] = description
        res = self._request("POST", path, body={"nativeDashboard": inner})
        if isinstance(res, dict):
            return res
        return {}

    def add_dashboard_chart(
        self,
        dashboard_id: str,
        dashboard_chart: Dict[str, Any],
        dashboard_query: Optional[Dict[str, Any]] = None,
        chart_layout: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Adds a new chart (and optional query + layout) to a Native Dashboard."""
        clean_id = self._encode_segment(dashboard_id, "dashboard_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/nativeDashboards/{clean_id}:addChart"
        body: Dict[str, Any] = {"dashboardChart": dashboard_chart}
        if dashboard_query is not None:
            body["dashboardQuery"] = dashboard_query
        if chart_layout is not None:
            body["chartLayout"] = chart_layout
        res = self._request("POST", path, body=body)
        if isinstance(res, dict):
            return res
        return {}

    def remove_dashboard_chart(
        self,
        dashboard_id: str,
        chart_id: str,
    ) -> Dict[str, Any]:
        """Removes a chart from a Native Dashboard."""
        clean_dash = self._encode_segment(dashboard_id, "dashboard_id")
        clean_chart = self._validate_segment(chart_id, "chart_id")
        full_chart_name = f"projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/dashboardCharts/{clean_chart}"
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/nativeDashboards/{clean_dash}:removeChart"
        res = self._request("POST", path, body={"dashboardChart": full_chart_name})
        if isinstance(res, dict):
            return res
        return {}

    def patch_dashboard_chart(
        self,
        chart_id: str,
        chart_payload: Dict[str, Any],
        update_mask: str,
        dashboard_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Updates an existing DashboardChart resource via nativeDashboards:editChart."""
        clean_id = self._validate_segment(chart_id, "chart_id")
        full_chart_name = f"projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/dashboardCharts/{clean_id}"
        existing_chart = self.get_dashboard_chart(clean_id)
        resolved_dash = dashboard_id
        if not resolved_dash and existing_chart:
            resolved_dash = existing_chart.get("nativeDashboard", "")
        if not resolved_dash:
            raise ValueError(f"Could not resolve nativeDashboard for chart '{clean_id}'.")
        clean_dash = self._encode_segment(resolved_dash, "dashboard_id")

        merged_chart: Dict[str, Any] = dict(existing_chart) if existing_chart else {"name": full_chart_name}
        merged_chart.update(chart_payload)
        if "name" not in merged_chart:
            merged_chart["name"] = full_chart_name

        # Normalize update_mask into editChart's editMask paths (prefixed with dashboard_chart.)
        mask_parts: List[str] = []
        for raw_field in (update_mask or "").split(","):
            field = raw_field.strip()
            if not field:
                continue
            if field == "visualization" and isinstance(chart_payload.get("visualization"), dict):
                vis = chart_payload["visualization"]
                if "markdown" in vis:
                    mask_parts.append("dashboard_chart.visualization.markdown")
                elif "button" in vis:
                    mask_parts.append("dashboard_chart.visualization.button")
                else:
                    mask_parts.append("dashboard_chart.visualization")
            elif field.startswith("dashboard_chart.") or field.startswith("dashboard_query."):
                mask_parts.append(field)
            else:
                mask_parts.append(f"dashboard_chart.{field}")

        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/nativeDashboards/{clean_dash}:editChart"
        body: Dict[str, Any] = {
            "dashboardChart": merged_chart,
            "editMask": ",".join(mask_parts) if mask_parts else "dashboard_chart.display_name",
        }
        res = self._request("POST", path, body=body)
        if isinstance(res, dict):
            return res
        return {}

    def patch_dashboard_query(
        self,
        query_id: str,
        query_payload: Dict[str, Any],
        update_mask: str,
    ) -> Dict[str, Any]:
        """Updates an existing DashboardQuery resource via PATCH."""
        clean_id = self._encode_segment(query_id, "query_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/dashboardQueries/{clean_id}"
        params: Dict[str, Any] = {"updateMask": update_mask} if update_mask else {}
        res = self._request("PATCH", path, params=params, body=query_payload)
        if isinstance(res, dict):
            return res
        return {}

    def validate_stats_query(
        self,
        raw_query: str,
        dialect: str = "DIALECT_STATS",
    ) -> ValidationResult:
        """Validates statistical or widget query syntax.

        ``valid=False`` only for server-reported compile errors; HTTP failures
        (network, auth, 429, 5xx) propagate as exceptions.
        """
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}:validateQuery"
        params = {
            "dialect": dialect,
            "allowUnreplacedPlaceholders": "false",
            "rawQuery": raw_query,
        }
        res = self._request("GET", path, params=params)
        return parse_validate_query_response(res, dialect=dialect, accepted_types=STATS_QUERY_TYPES)
