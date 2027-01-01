"""SecOpsEngine: composed from per-area capability mixins.

Each mixin under this package declares its public methods with
``@capability(...)`` metadata; ``EngineBase`` registers them per instance.
"""

from typing import Any, List, Optional

from secops_engine_sdk.engine.registry import WorkflowCapability
from secops_engine_sdk.engine.facade._base import EngineBase
from secops_engine_sdk.engine.facade.search import SearchMixin
from secops_engine_sdk.engine.facade.cases import CasesMixin
from secops_engine_sdk.engine.facade.case_config import CaseConfigMixin
from secops_engine_sdk.engine.facade.rules import RulesMixin
from secops_engine_sdk.engine.facade.mitre import MitreMixin
from secops_engine_sdk.engine.facade.curated import CuratedDetectionsMixin
from secops_engine_sdk.engine.facade.dashboards import DashboardsMixin
from secops_engine_sdk.engine.facade.data_tables import DataTablesMixin
from secops_engine_sdk.engine.facade.soar_automation import SoarAutomationMixin
from secops_engine_sdk.engine.facade.soar_settings import SoarSettingsMixin
from secops_engine_sdk.engine.facade.ingestion import IngestionMixin
from secops_engine_sdk.engine.facade.tenant import TenantMixin
from secops_engine_sdk.engine.facade.operations import OperationsMixin
from secops_engine_sdk.engine.facade.threat_intel import ThreatIntelMixin


class SecOpsEngine(
    SearchMixin,
    CasesMixin,
    SoarAutomationMixin,
    CuratedDetectionsMixin,
    RulesMixin,
    DashboardsMixin,
    TenantMixin,
    IngestionMixin,
    SoarSettingsMixin,
    CaseConfigMixin,
    DataTablesMixin,
    OperationsMixin,
    MitreMixin,
    ThreatIntelMixin,
    EngineBase,
):
    """The central workflow engine exposing high-level SecOps domain capabilities."""

    def execute(
        self,
        capability_id: str,
        *args: Any,
        enforce_agent_policy: bool = True,
        **kwargs: Any,
    ) -> Any:
        """Universal capability dispatcher.

        Executes any registered workflow capability by its capability ID (e.g. 'dashboards.health_check')
        or its MCP tool name (e.g. 'run_dashboard_health_check').

        Args:
            capability_id: Capability ID or MCP tool name.
            *args: Positional arguments forwarded to the capability handler.
            enforce_agent_policy: Defaults to True so autonomous dispatchers enforce
                the require-filter policy on unbounded queries (Invariant #9).
            **kwargs: Keyword arguments forwarded to the capability handler.

        Returns:
            The output returned by the capability's handler.
        """
        return self.registry.execute(
            capability_id,
            *args,
            enforce_agent_policy=enforce_agent_policy,
            **kwargs,
        )

    def list_capabilities(
        self,
        category: Optional[str] = None,
        domain: Optional[str] = None,
        kind: Optional[str] = None,
    ) -> List[WorkflowCapability]:
        """Lists capabilities available in this engine instance."""
        return self.registry.list_capabilities(
            category=category,
            domain=domain,
            kind=kind,
        )
