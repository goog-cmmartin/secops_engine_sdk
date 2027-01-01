"""Google SecOps Provider Adapter.

Responsible exclusively for translating canonical domain operations to/from live
Google SecOps (Chronicle) REST & Long Running Operation (LRO) APIs.
"""

from secops_engine_sdk.adapters._transport import (
    SecOpsApiError,
    QueryValidationUnavailableError,
    UDM_SEARCH_QUERY_TYPES,
    STATS_QUERY_TYPES,
    parse_validate_query_response,
    _extract_error_message,  # noqa: F401 - imported by tests/test_sdk_write_path_fixes.py
)
from secops_engine_sdk.adapters.areas.search import SearchApi
from secops_engine_sdk.adapters.areas.cases import CasesApi
from secops_engine_sdk.adapters.areas.soar_automation import SoarAutomationApi
from secops_engine_sdk.adapters.areas.curated import CuratedDetectionsApi
from secops_engine_sdk.adapters.areas.dashboards import DashboardsApi
from secops_engine_sdk.adapters.areas.ingestion import IngestionApi
from secops_engine_sdk.adapters.areas.tenant import TenantApi
from secops_engine_sdk.adapters.areas.soar_settings import SoarSettingsApi
from secops_engine_sdk.adapters.areas.data_tables import DataTablesApi
from secops_engine_sdk.adapters.areas.rules import RulesApi
from secops_engine_sdk.adapters.areas.operations import OperationsApi
from secops_engine_sdk.adapters.areas.threat_intel import ThreatIntelApi

__all__ = [
    "GoogleSecOpsAdapter",
    "SecOpsApiError",
    "QueryValidationUnavailableError",
    "UDM_SEARCH_QUERY_TYPES",
    "STATS_QUERY_TYPES",
    "parse_validate_query_response",
]


class GoogleSecOpsAdapter(
    SearchApi,
    CasesApi,
    SoarAutomationApi,
    CuratedDetectionsApi,
    DashboardsApi,
    IngestionApi,
    TenantApi,
    SoarSettingsApi,
    DataTablesApi,
    RulesApi,
    OperationsApi,
    ThreatIntelApi,
):
    """Google SecOps (Chronicle SIEM + SOAR) REST adapter, composed from per-area mixins."""
