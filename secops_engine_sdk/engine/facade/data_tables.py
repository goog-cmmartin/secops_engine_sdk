"""Engine mixin: Data tables and rows."""

from typing import Any, Dict, List, Optional, Union


from secops_engine_sdk.engine.domain import (
    DataTable,
    DataTableHealthReport,
    DataTableListResult,
    DataTableRowListResult,
)
from secops_engine_sdk.engine.workflows.data_tables import (
    ListDataTablesWorkflow,
    GetDataTableWorkflow,
    CreateDataTableWorkflow,
    PatchDataTableWorkflow,
    DeleteDataTableWorkflow,
    ListDataTableRowsWorkflow,
    AddDataTableRowsWorkflow,
    DeleteDataTableRowWorkflow,
    BulkDeleteDataTableRowsWorkflow,
)
from secops_engine_sdk.engine.workflows.data_table_health import (
    AuditDataTableHealthWorkflow,
)
from secops_engine_sdk.engine.facade._base import capability


class DataTablesMixin:
    """Data tables and rows."""

    _WORKFLOWS = {
        "_list_data_tables_wf": lambda e: ListDataTablesWorkflow(e.adapter),
        "_get_data_table_wf": lambda e: GetDataTableWorkflow(e.adapter),
        "_create_data_table_wf": lambda e: CreateDataTableWorkflow(e.adapter),
        "_patch_data_table_wf": lambda e: PatchDataTableWorkflow(e.adapter),
        "_delete_data_table_wf": lambda e: DeleteDataTableWorkflow(e.adapter),
        "_list_data_table_rows_wf": lambda e: ListDataTableRowsWorkflow(e.adapter),
        "_add_data_table_rows_wf": lambda e: AddDataTableRowsWorkflow(e.adapter),
        "_delete_data_table_row_wf": lambda e: DeleteDataTableRowWorkflow(e.adapter),
        "_delete_data_table_rows_wf": lambda e: BulkDeleteDataTableRowsWorkflow(e.adapter),
        "_audit_data_table_health_wf": lambda e: AuditDataTableHealthWorkflow(e.adapter),
    }

    # -------------------------------------------------------------------------
    # Chronicle SIEM Data Tables
    # -------------------------------------------------------------------------

    @capability(
        capability_id="data_table.list",
        name="List Data Tables",
        description="Lists all structured Data Tables defined in Chronicle SIEM.",
        category="data_table",
        mcp_tool_name="list_data_tables",
        composed=False,
        # Explicit: detection/config inventory sized by tenant configuration (not event volume)
        # and capped by max_results/page_size; agents audit it as a whole.
        cardinality="bounded",
        evidence_path="evidence/data_table/list",
    )
    def list_data_tables(
        self,
        page_size: int = 100,
        page_token: Optional[str] = None,
        order_by: Optional[str] = None,
    ) -> DataTableListResult:
        """Lists structured data tables in Chronicle SIEM."""
        return self._list_data_tables_wf.execute(
            page_size=page_size,
            page_token=page_token,
            order_by=order_by,
        )

    @capability(
        capability_id="data_table.get",
        name="Get Data Table",
        description="Retrieves schema, columns, TTL, and metadata for a Chronicle SIEM Data Table.",
        category="data_table",
        mcp_tool_name="get_data_table",
        composed=False,
        evidence_path="evidence/data_table/get",
    )
    def get_data_table(self, table_name_or_id: str) -> DataTable:
        """Gets schema and metadata for a specific Chronicle SIEM Data Table."""
        return self._get_data_table_wf.execute(table_name_or_id=table_name_or_id)

    @capability(
        capability_id="data_table.create",
        name="Create Data Table",
        description="Creates a new structured Data Table with typed column definitions in Chronicle SIEM.",
        category="data_table",
        mcp_tool_name="create_data_table",
        composed=False,
        side_effects=["create_data_table"],
        evidence_path="evidence/data_table/create",
    )
    def create_data_table(
        self,
        table_id: str,
        display_name: Optional[str] = None,
        description: Optional[str] = None,
        column_info: Optional[List[Dict[str, Any]]] = None,
        row_time_to_live: Optional[str] = None,
        scope_info: Optional[Dict[str, Any]] = None,
    ) -> DataTable:
        """Creates a new structured Data Table with column definitions in Chronicle SIEM."""
        return self._create_data_table_wf.execute(
            table_id=table_id,
            display_name=display_name,
            description=description,
            column_info=column_info,
            row_time_to_live=row_time_to_live,
            scope_info=scope_info,
        )

    @capability(
        capability_id="data_table.patch",
        name="Update Data Table",
        description="Updates description, TTL, or scope info of an existing Chronicle SIEM Data Table.",
        category="data_table",
        mcp_tool_name="patch_data_table",
        composed=False,
        side_effects=["write_data_table"],
        evidence_path="evidence/data_table/patch",
    )
    def patch_data_table(
        self,
        table_name_or_id: str,
        description: Optional[str] = None,
        row_time_to_live: Optional[str] = None,
        scope_info: Optional[Dict[str, Any]] = None,
        update_mask: Optional[str] = None,
    ) -> DataTable:
        """Updates description, TTL, or scope info of an existing Data Table."""
        return self._patch_data_table_wf.execute(
            table_name_or_id=table_name_or_id,
            description=description,
            row_time_to_live=row_time_to_live,
            scope_info=scope_info,
            update_mask=update_mask,
        )

    @capability(
        capability_id="data_table.delete",
        name="Delete Data Table",
        description="Deletes a structured Data Table from Chronicle SIEM. The API refuses a table that still has rows unless force=True, which deletes the rows too.",
        category="data_table",
        mcp_tool_name="delete_data_table",
        composed=False,
        side_effects=["delete_data_table"],
        evidence_path="evidence/data_table/delete",
    )
    def delete_data_table(self, table_name_or_id: str, force: bool = False) -> Dict[str, Any]:
        """Deletes a Chronicle SIEM Data Table; ``force=True`` also deletes a table that has rows."""
        return self._delete_data_table_wf.execute(table_name_or_id=table_name_or_id, force=force)

    @capability(
        capability_id="data_table.list_rows",
        name="List Data Table Rows",
        description="Queries and filters rows contained within a Chronicle SIEM Data Table.",
        category="data_table",
        mcp_tool_name="list_data_table_rows",
        composed=False,
        evidence_path="evidence/data_table/list_rows",
    )
    def list_data_table_rows(
        self,
        table_name_or_id: str,
        page_size: int = 50,
        page_token: Optional[str] = None,
        filter_expr: Optional[str] = None,
    ) -> DataTableRowListResult:
        """Lists rows contained within a Chronicle SIEM Data Table."""
        return self._list_data_table_rows_wf.execute(
            table_name_or_id=table_name_or_id,
            page_size=page_size,
            page_token=page_token,
            filter_expr=filter_expr,
        )

    @capability(
        capability_id="data_table.add_rows",
        name="Add Data Table Rows",
        description="Creates or appends rows in bulk to a Chronicle SIEM Data Table.",
        category="data_table",
        mcp_tool_name="add_data_table_rows",
        composed=False,
        side_effects=["write_data_table_rows"],
        evidence_path="evidence/data_table/add_rows",
    )
    def add_data_table_rows(
        self,
        table_name_or_id: str,
        rows: Union[List[Dict[str, Any]], Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Creates or appends rows in bulk to a Chronicle SIEM Data Table.

        Supports a single row dictionary or a list of row dictionaries.
        """
        row_list = [rows] if isinstance(rows, dict) else list(rows)
        return self._add_data_table_rows_wf.execute(
            table_name_or_id=table_name_or_id,
            rows=row_list,
        )

    @capability(
        capability_id="data_table.delete_row",
        name="Delete Data Table Row",
        description="Deletes a single row from a Chronicle SIEM Data Table by row ID.",
        category="data_table",
        mcp_tool_name="delete_data_table_row",
        composed=False,
        side_effects=["delete_data_table_rows"],
        evidence_path="evidence/data_table/delete_row",
    )
    def delete_data_table_row(
        self,
        table_name_or_id: str,
        row_id: str,
    ) -> Dict[str, Any]:
        """Deletes a single row from a Chronicle SIEM Data Table by row ID."""
        return self._delete_data_table_row_wf.execute(
            table_name_or_id=table_name_or_id,
            row_id=row_id,
        )

    @capability(
        capability_id="data_table.delete_rows",
        name="Delete Data Table Rows (bulk)",
        description="Deletes many rows from a Chronicle SIEM Data Table by row ID or row name, 1,000 per bulkDelete request (v1beta). Use it instead of data_table.delete_row for more than a few rows: per-row deletes have a per-minute quota.",
        category="data_table",
        mcp_tool_name="delete_data_table_rows",
        composed=False,
        side_effects=["delete_data_table_rows"],
        evidence_path="evidence/data_table/delete_rows",
    )
    def delete_data_table_rows(self, table_name_or_id: str, row_ids: List[str]) -> Dict[str, Any]:
        """Deletes ``row_ids`` (IDs or full row names) from a data table in bulk."""
        return self._delete_data_table_rows_wf.execute(table_name_or_id=table_name_or_id, row_ids=list(row_ids))

    @capability(
        capability_id="data_table.audit_health",
        name="Audit Data Table Governance & Lineage",
        description="Audits Data Tables across the tenant for lifecycle recency, schema integrity, and detection false-negative risks.",
        category="data_table",
        mcp_tool_name="audit_data_tables",
        composed=True,
        uses=("data_table.list", "rule.list"),
        evidence_path="evidence/data_table/audit_health",
    )
    def audit_data_table_health(
        self,
        lookback_days: int = 14,
        stale_days: int = 180,
        correlate_rules: bool = True,
        max_tables: int = 200,
    ) -> DataTableHealthReport:
        """Audits Data Tables for recency, schema hygiene, empty referenced detection risks, and lineage."""
        return self._audit_data_table_health_wf.execute(
            lookback_days=lookback_days,
            stale_days=stale_days,
            correlate_rules=correlate_rules,
            max_tables=max_tables,
        )
