"""Google SecOps adapter: Data tables and rows."""

from typing import Any, Dict, List, Optional


from secops_engine_sdk.adapters._transport import (
    AdapterTransport,
)


class DataTablesApi(AdapterTransport):
    """Data tables and rows."""

    # -------------------------------------------------------------------------
    # Chronicle SIEM Data Tables (projects.locations.instances.dataTables)
    # -------------------------------------------------------------------------

    def list_data_tables(
        self,
        page_size: int = 100,
        page_token: Optional[str] = None,
        order_by: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists structured data tables in Chronicle SIEM."""
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/dataTables"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        if order_by:
            params["orderBy"] = order_by
        return self._request("GET", path, params=params)

    def get_data_table(self, table_name_or_id: str) -> Dict[str, Any]:
        """Gets metadata and schema for a specific Chronicle SIEM Data Table."""
        clean_id = self._encode_segment(table_name_or_id, "table_name_or_id")
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/dataTables/{clean_id}"
        return self._request("GET", path)

    def create_data_table(
        self,
        table_id: str,
        display_name: Optional[str] = None,
        description: Optional[str] = None,
        column_info: Optional[List[Dict[str, Any]]] = None,
        row_time_to_live: Optional[str] = None,
        scope_info: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Creates a new structured Data Table in Chronicle SIEM."""
        clean_id = self._validate_segment(table_id, "table_id")
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/dataTables"
        params = {"dataTableId": clean_id}
        body: Dict[str, Any] = {
            "displayName": display_name or clean_id,
            "columnInfo": column_info or [],
        }
        if description:
            body["description"] = description
        if row_time_to_live:
            body["rowTimeToLive"] = row_time_to_live
        if scope_info:
            body["scopeInfo"] = scope_info
        return self._request("POST", path, params=params, body=body)

    def patch_data_table(
        self,
        table_name_or_id: str,
        description: Optional[str] = None,
        row_time_to_live: Optional[str] = None,
        scope_info: Optional[Dict[str, Any]] = None,
        update_mask: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Updates metadata, TTL, or scope info for an existing Data Table."""
        raw_id = self._validate_segment(table_name_or_id, "table_name_or_id")
        clean_id = self._encode_segment(table_name_or_id, "table_name_or_id")
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/dataTables/{clean_id}"
        body: Dict[str, Any] = {
            "name": f"projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/dataTables/{raw_id}"
        }
        mask_parts = []
        if description is not None:
            body["description"] = description
            mask_parts.append("description")
        if row_time_to_live is not None:
            body["rowTimeToLive"] = row_time_to_live
            mask_parts.append("rowTimeToLive")
        if scope_info is not None:
            body["scopeInfo"] = scope_info
            mask_parts.append("scopeInfo")

        params: Dict[str, Any] = {}
        if update_mask:
            params["updateMask"] = update_mask
        elif mask_parts:
            params["updateMask"] = ",".join(mask_parts)

        return self._request("PATCH", path, params=params if params else None, body=body)

    def delete_data_table(self, table_name_or_id: str, force: bool = False) -> Dict[str, Any]:
        """Deletes a Chronicle SIEM Data Table.

        The API refuses a table that still has rows (failed_precondition) unless ``force``.
        """
        clean_id = self._encode_segment(table_name_or_id, "table_name_or_id")
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/dataTables/{clean_id}"
        return self._request("DELETE", path, params={"force": "true"} if force else None)

    def list_data_table_rows(
        self,
        table_name_or_id: str,
        page_size: int = 50,
        page_token: Optional[str] = None,
        filter_expr: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists rows contained within a Chronicle SIEM Data Table."""
        clean_id = self._encode_segment(table_name_or_id, "table_name_or_id")
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/dataTables/{clean_id}/dataTableRows"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        if filter_expr:
            params["filter"] = filter_expr
        return self._request("GET", path, params=params)

    def bulk_create_data_table_rows(
        self,
        table_name_or_id: str,
        rows: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Creates data table rows in bulk in Chronicle SIEM."""
        clean_id = self._encode_segment(table_name_or_id, "table_name_or_id")
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/dataTables/{clean_id}/dataTableRows:bulkCreate"
        # Each row is {"values": [...], optional "rowTimeToLive"} or a list of values, in column
        # order. The API's CreateDataTableRowRequest field is "dataTableRow" (max 1,000 per call).
        requests = []
        for i, r in enumerate(rows):
            if isinstance(r, dict) and isinstance(r.get("values"), (list, tuple)):
                requests.append({"dataTableRow": {**r, "values": [str(v) for v in r["values"]]}})
            elif isinstance(r, (list, tuple)):
                requests.append({"dataTableRow": {"values": [str(v) for v in r]}})
            else:
                raise ValueError(
                    f"Row {i} must be a list of values or a dict with a 'values' list (column order); got {r!r}."
                )
        body = {"requests": requests}
        return self._request("POST", path, body=body)

    def bulk_delete_data_table_rows(
        self,
        table_name_or_id: str,
        row_ids: List[str],
    ) -> Dict[str, Any]:
        """Deletes up to 1,000 rows in one request (``dataTableRows:bulkDelete``, v1beta).

        Accepts row IDs or full row resource names. One request counts once against the
        quota, unlike per-row deletes, whose per-minute quota a few hundred rows exhaust.
        """
        raw_table = self._validate_segment(table_name_or_id, "table_name_or_id")
        clean_table_id = self._encode_segment(table_name_or_id, "table_name_or_id")
        if len(row_ids) > 1000:
            raise ValueError(f"bulkDelete accepts at most 1,000 rows per request; got {len(row_ids)}.")
        parent = f"projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/dataTables/{raw_table}"
        names = []
        for rid in row_ids:
            rid = str(rid)
            if "/" in rid:
                if not rid.startswith(parent + "/dataTableRows/"):
                    raise ValueError(f"Row name {rid!r} is not in data table {raw_table!r}.")
                names.append(rid)
            else:
                names.append(f"{parent}/dataTableRows/{self._validate_segment(rid, 'row_id')}")
        path = f"/v1beta/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/dataTables/{clean_table_id}/dataTableRows:bulkDelete"
        return self._request("POST", path, body={"names": names})

    def delete_data_table_row(
        self,
        table_name_or_id: str,
        row_id: str,
    ) -> Dict[str, Any]:
        """Deletes a specific row from a Chronicle SIEM Data Table."""
        clean_table_id = self._encode_segment(table_name_or_id, "table_name_or_id")
        clean_row_id = self._encode_segment(row_id, "row_id")
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/dataTables/{clean_table_id}/dataTableRows/{clean_row_id}"
        return self._request("DELETE", path)
