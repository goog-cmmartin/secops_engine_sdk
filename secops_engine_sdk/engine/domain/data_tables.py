"""Data tables and data table health."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

from typing import Any, Dict, List, Optional
from secops_engine_sdk.engine.domain.common import (
    UniversalBatchMixin,
)


@dataclass
class DataTableColumnInfo:
    """Column definition within a Google Chronicle SIEM Data Table."""
    column_index: int
    original_column: str
    column_type: str = "STRING"
    mapped_column_path: Optional[str] = None
    key_column: bool = False
    repeated_values: bool = False
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def column_name(self) -> str:
        """Alias for original_column."""
        return self.original_column

    @property
    def data_type(self) -> str:
        """Alias for column_type."""
        return self.column_type

    @property
    def is_key_column(self) -> bool:
        """Alias for key_column."""
        return self.key_column


@dataclass
class DataTableRow:
    """Single row of values inside a Google Chronicle SIEM Data Table."""
    name: str
    values: List[str] = field(default_factory=list)
    id: str = ""
    create_time: Optional[datetime] = None
    update_time: Optional[datetime] = None
    row_time_to_live: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        if not self.id and self.name:
            self.id = self.name.split("/")[-1]

    @property
    def row_id(self) -> str:
        """Alias for the row identifier."""
        return self.id


@dataclass
class DataTable:
    """Google Chronicle SIEM structured Data Table metadata and schema."""
    name: str
    id: str
    display_name: str
    description: Optional[str] = None
    column_info: List[DataTableColumnInfo] = field(default_factory=list)
    approximate_row_count: Optional[int] = None
    rule_associations_count: Optional[int] = None
    rules: List[str] = field(default_factory=list)
    row_time_to_live: Optional[str] = None
    scope_info: Optional[Dict[str, Any]] = None
    data_table_uuid: Optional[str] = None
    create_time: Optional[datetime] = None
    update_time: Optional[datetime] = None
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def table_id(self) -> str:
        """Alias for the data table identifier."""
        return self.id


@dataclass
class DataTableListResult(UniversalBatchMixin):
    """Result container for listed Chronicle SIEM Data Tables."""
    tables: List[DataTable]
    next_page_token: Optional[str] = None
    total_size: Optional[int] = None
    provenance: Dict[str, Any] = field(default_factory=dict)

    @property
    def items(self) -> List[DataTable]:
        """Uniform alias for batch results across all engine domains."""
        return self.tables

    @property
    def data_tables(self) -> List[DataTable]:
        """Convenience alias for listed tables."""
        return self.tables


@dataclass
class DataTableRowListResult(UniversalBatchMixin):
    """Result container for listed rows within a Chronicle SIEM Data Table."""
    table_name: str
    rows: List[DataTableRow]
    next_page_token: Optional[str] = None
    total_size: Optional[int] = None
    provenance: Dict[str, Any] = field(default_factory=dict)

    @property
    def items(self) -> List[DataTableRow]:
        """Uniform alias for batch results across all engine domains."""
        return self.rows


class DataTableHealthStatus(str, Enum):
    """Health classification and governance status for Data Tables."""
    HEALTHY = "HEALTHY"
    EMPTY_REFERENCED = "EMPTY_REFERENCED"
    ORPHAN = "ORPHAN"
    RECENTLY_CREATED = "RECENTLY_CREATED"
    RECENTLY_MODIFIED = "RECENTLY_MODIFIED"
    SCHEMA_ISSUE = "SCHEMA_ISSUE"
    STALE = "STALE"
    UNKNOWN = "UNKNOWN"


@dataclass
class DataTableHealthFinding:
    """Actionable health and lineage finding for an individual Data Table."""
    table_id: str
    display_name: str
    description: Optional[str]
    approximate_row_count: Optional[int]
    column_count: int
    key_columns: List[str]
    row_time_to_live: Optional[str]
    create_time: Optional[datetime]
    update_time: Optional[datetime]
    associated_rules: List[str]
    associated_dashboards: List[str]
    rule_associations_count: int
    status: DataTableHealthStatus
    details: str
    remediation_steps: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DataTableHealthReport(UniversalBatchMixin):
    """Comprehensive health, lineage, and governance audit report for Data Tables."""
    total_tables_audited: int
    healthy_count: int
    empty_referenced_count: int
    orphan_count: int
    recently_created_count: int
    recently_modified_count: int
    stale_count: int
    schema_issue_count: int
    findings: List[DataTableHealthFinding] = field(default_factory=list)
    unknown_count: int = 0
    lineage_available: bool = True
    lineage_error: Optional[str] = None
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def items(self) -> List[DataTableHealthFinding]:
        return self.findings
