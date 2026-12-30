"""Google SecOps adapter: Cloud Logging and Cloud Monitoring queries."""

from typing import Any, Dict, List, Optional


from secops_engine_sdk.adapters._transport import (
    AdapterTransport,
)


class OperationsApi(AdapterTransport):
    """Cloud Logging and Cloud Monitoring queries."""

    def query_cloud_logging(
        self,
        filter_str: str,
        project_ids: Optional[List[str]] = None,
        page_size: int = 50,
        page_token: Optional[str] = None,
        order_by: str = "timestamp desc",
    ) -> Dict[str, Any]:
        """Queries Google Cloud Logging API (v2/entries:list) via OAuth token."""
        url = "https://logging.googleapis.com/v2/entries:list"
        projects = project_ids or [self.project_id]
        body: Dict[str, Any] = {
            "resourceNames": [f"projects/{p}" for p in projects],
            "filter": filter_str,
            "orderBy": order_by,
            "pageSize": page_size,
        }
        if page_token:
            body["pageToken"] = page_token
        return self._request("POST", url, body=body)

    def query_cloud_monitoring_time_series(
        self,
        filter_str: str,
        start_time: str,
        end_time: str,
        project_id: Optional[str] = None,
        alignment_period: Optional[str] = None,
        per_series_aligner: Optional[str] = None,
        cross_series_reducer: Optional[str] = None,
        group_by_fields: Optional[List[str]] = None,
        page_size: int = 50,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Queries Google Cloud Monitoring API (v3/projects/{project_id}/timeSeries) via OAuth token."""
        proj = project_id or self.project_id
        url = f"https://monitoring.googleapis.com/v3/projects/{proj}/timeSeries"
        params: Dict[str, Any] = {
            "filter": filter_str,
            "interval.startTime": start_time,
            "interval.endTime": end_time,
            "pageSize": page_size,
        }
        if alignment_period:
            params["aggregation.alignmentPeriod"] = alignment_period
        if per_series_aligner:
            params["aggregation.perSeriesAligner"] = per_series_aligner
        if cross_series_reducer:
            params["aggregation.crossSeriesReducer"] = cross_series_reducer
        if group_by_fields:
            params["aggregation.groupByFields"] = group_by_fields
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", url, params=params)
