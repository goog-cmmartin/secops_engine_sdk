"""Engine mixin: Tenant settings, data RBAC, identity, profiling."""

from typing import Any, Dict, List, Optional


from secops_engine_sdk.engine.domain import (
    LogProcessingPipelineBatch,
    LogProcessingPipelineDetail,
    ManagedDomainSettings,
    PreviewFeatureBatch,
    PreviewFeatureSummary,
    DataAccessScopeBatch,
    DataAccessScopeDetail,
    DataAccessLabelBatch,
    DataAccessLabelDetail,
    EnvironmentScopeBatch,
    GeminiAgentSettings,
    EntityRiskConfig,
    TenantInstanceDetails,
    ChronicleCustomRole,
    ChronicleIamRoleBinding,
    IdentityGovernanceReport,
)
from secops_engine_sdk.engine.workflows.data_rbac import (
    GetDataAccessLabelWorkflow,
    GetDataAccessScopeWorkflow,
    SearchDataAccessLabelsWorkflow,
    SearchDataAccessScopesWorkflow,
    SearchEnvironmentScopesWorkflow,
)
from secops_engine_sdk.engine.workflows.preview_feature import (
    GetPreviewFeatureWorkflow,
    ListPreviewFeaturesWorkflow,
)
from secops_engine_sdk.engine.workflows.siem_settings import (
    GetAgentSettingsWorkflow,
    GetEntityRiskConfigWorkflow,
    GetLogProcessingPipelineDetailWorkflow,
    GetManagedDomainSettingsWorkflow,
    GetTenantInstanceWorkflow,
    SearchLogProcessingPipelinesWorkflow,
)
from secops_engine_sdk.engine.workflows.identity_governance import IdentityGovernanceWorkflow
from secops_engine_sdk.engine.domain import (
    IdentityFidelityMetric,
    EntityGraphSource,
    LogSourceVolumeMetric,
    TenantTelemetryProfile,
)
from secops_engine_sdk.engine.workflows.tenant_profiling import TenantProfilingWorkflow
from secops_engine_sdk.engine.facade._base import capability


class TenantMixin:
    """Tenant settings, data RBAC, identity, profiling."""

    _WORKFLOWS = {
        "_get_managed_domains_wf": lambda e: GetManagedDomainSettingsWorkflow(e.adapter),
        "_search_pipelines_wf": lambda e: SearchLogProcessingPipelinesWorkflow(e.adapter),
        "_get_pipeline_wf": lambda e: GetLogProcessingPipelineDetailWorkflow(e.adapter),
        "_list_preview_features_wf": lambda e: ListPreviewFeaturesWorkflow(e.adapter),
        "_get_preview_feature_wf": lambda e: GetPreviewFeatureWorkflow(e.adapter),
        "_search_data_access_scopes_wf": lambda e: SearchDataAccessScopesWorkflow(e.adapter),
        "_get_data_access_scope_wf": lambda e: GetDataAccessScopeWorkflow(e.adapter),
        "_search_data_access_labels_wf": lambda e: SearchDataAccessLabelsWorkflow(e.adapter),
        "_get_data_access_label_wf": lambda e: GetDataAccessLabelWorkflow(e.adapter),
        "_search_environment_scopes_wf": lambda e: SearchEnvironmentScopesWorkflow(e.adapter),
        "_get_agent_settings_wf": lambda e: GetAgentSettingsWorkflow(e.adapter),
        "_get_entity_risk_config_wf": lambda e: GetEntityRiskConfigWorkflow(e.adapter),
        "_get_tenant_instance_wf": lambda e: GetTenantInstanceWorkflow(e.adapter),
        "_tenant_profiling_wf": lambda e: TenantProfilingWorkflow(e.adapter),
    }

    @capability(
        capability_id="siem.managed_domains.get",
        name="Get Managed Email Domains Settings",
        description="Retrieves approved email domains for report deliveries and alerts.",
        category="siem_settings",
        mcp_tool_name="get_managed_domain_settings",
        composed=False,
        evidence_path="evidence/siem_settings/managed_domains",
    )
    def get_managed_domain_settings(self) -> ManagedDomainSettings:
        """Retrieves approved email domains configured for report deliveries and alerts."""
        return self._get_managed_domains_wf.execute()

    @capability(
        capability_id="pipeline.search",
        name="Search Log Processing Pipelines",
        description="Discovers and lists Data Processing Pipelines with parser transforms and Bindplane SaaS links.",
        category="siem_settings",
        mcp_tool_name="search_log_processing_pipelines",
        composed=False,
        evidence_path="evidence/siem_settings/pipelines/search",
    )
    def search_log_processing_pipelines(
        self,
        query: Optional[str] = None,
        log_type: Optional[str] = None,
        limit: int = 50,
    ) -> LogProcessingPipelineBatch:
        """Discovers and lists Data Processing Pipelines."""
        return self._search_pipelines_wf.execute(
            query=query,
            log_type=log_type,
            limit=limit,
        )

    @capability(
        capability_id="pipeline.get",
        name="Log Processing Pipeline Deep Inspection",
        description="Retrieves full transform statements and stream bindings for a Data Processing Pipeline.",
        category="siem_settings",
        mcp_tool_name="get_log_processing_pipeline",
        composed=False,
        evidence_path="evidence/siem_settings/pipelines/get",
    )
    def get_log_processing_pipeline(self, identifier_or_title: str) -> LogProcessingPipelineDetail:
        """Retrieves full transform statements and Bindplane link for a Data Processing Pipeline."""
        return self._get_pipeline_wf.execute(identifier_or_title)

    # --------------------------------------------------------------------------
    # Milestone 5.12: SIEM Settings - Preview Features & Data RBAC
    # --------------------------------------------------------------------------

    @capability(
        capability_id="preview_feature.list",
        name="List Preview Features",
        description="Discovers customer preview feature flags, enablement states, retirement schedules, and docs.",
        category="preview_feature",
        mcp_tool_name="list_preview_features",
        composed=False,
        evidence_path="evidence/preview_feature/list",
    )
    def list_preview_features(
        self,
        enabled_only: bool = False,
        query: str = "",
        limit: int = 100,
    ) -> PreviewFeatureBatch:
        """Discovers and filters customer preview features."""
        return self._list_preview_features_wf.execute(
            enabled_only=enabled_only,
            query=query,
            limit=limit,
        )

    @capability(
        capability_id="preview_feature.get",
        name="Get Preview Feature Deep Inspection",
        description="Retrieves specific preview feature configuration, documentation, and retirement dates.",
        category="preview_feature",
        mcp_tool_name="get_preview_feature",
        composed=False,
        evidence_path="evidence/preview_feature/get",
    )
    def get_preview_feature(self, feature_id: str) -> PreviewFeatureSummary:
        """Retrieves detailed configuration and status for a preview feature."""
        return self._get_preview_feature_wf.execute(feature_id=feature_id)

    @capability(
        capability_id="data_rbac.scope.search",
        name="Search Data Access Scopes",
        description="Discovers and filters Data Access RBAC Scopes and allow/deny label counts.",
        category="data_rbac",
        mcp_tool_name="search_data_access_scopes",
        composed=False,
        evidence_path="evidence/data_rbac/scope/search",
    )
    def search_data_access_scopes(
        self,
        query: str = "",
        limit: int = 100,
    ) -> DataAccessScopeBatch:
        """Discovers and filters Data Access Scopes."""
        return self._search_data_access_scopes_wf.execute(query=query, limit=limit)

    @capability(
        capability_id="data_rbac.scope.get",
        name="Data Access Scope Deep Inspection",
        description="Retrieves deep configuration of a Data Access Scope including label attachments.",
        category="data_rbac",
        mcp_tool_name="get_data_access_scope",
        composed=False,
        evidence_path="evidence/data_rbac/scope/get",
    )
    def get_data_access_scope(self, scope_id: str) -> DataAccessScopeDetail:
        """Retrieves deep configuration of a Data Access Scope."""
        return self._get_data_access_scope_wf.execute(scope_id=scope_id)

    @capability(
        capability_id="data_rbac.label.search",
        name="Search Data Access Labels",
        description="Discovers Data Access Labels and their associated UDM filter query definitions.",
        category="data_rbac",
        mcp_tool_name="search_data_access_labels",
        composed=False,
        evidence_path="evidence/data_rbac/label/search",
    )
    def search_data_access_labels(
        self,
        query: str = "",
        limit: int = 100,
    ) -> DataAccessLabelBatch:
        """Discovers and filters Data Access Labels."""
        return self._search_data_access_labels_wf.execute(query=query, limit=limit)

    @capability(
        capability_id="data_rbac.label.get",
        name="Data Access Label Deep Inspection",
        description="Retrieves full configuration of a Data Access Label including UDM filter expression.",
        category="data_rbac",
        mcp_tool_name="get_data_access_label",
        composed=False,
        evidence_path="evidence/data_rbac/label/get",
    )
    def get_data_access_label(self, label_id: str) -> DataAccessLabelDetail:
        """Retrieves deep configuration of a Data Access Label."""
        return self._get_data_access_label_wf.execute(label_id=label_id)

    @capability(
        capability_id="data_rbac.environment.search",
        name="Search SOAR Environments and Scopes",
        description="Discovers SOAR multi-tenant environments and inspects their bound Data Access Scopes.",
        category="data_rbac",
        mcp_tool_name="search_environment_scopes",
        composed=False,
        evidence_path="evidence/data_rbac/environment/search",
    )
    def search_environment_scopes(
        self,
        query: str = "",
        limit: int = 100,
    ) -> EnvironmentScopeBatch:
        """Discovers SOAR environments and inspects bound Data Access Scopes."""
        return self._search_environment_scopes_wf.execute(query=query, limit=limit)

    @capability(
        capability_id="siem.agent_settings.get",
        name="Get Gemini Triage & Investigation Agent Settings",
        description="Retrieves tenant configuration for automated triage, investigation filters, delays, and quotas.",
        category="siem_settings",
        mcp_tool_name="get_agent_settings",
        composed=False,
        evidence_path="evidence/siem_settings/agent_settings/get",
    )
    def get_agent_settings(self) -> GeminiAgentSettings:
        """Retrieves Gemini Triage & Investigation Agent settings."""
        return self._get_agent_settings_wf.execute()

    @capability(
        capability_id="siem.risk_config.get",
        name="Get Entity Risk Scoring Configuration",
        description="Retrieves UEBA entity risk scoring defaults, detection/alert scores, and weighting coefficients.",
        category="siem_settings",
        mcp_tool_name="get_entity_risk_config",
        composed=False,
        evidence_path="evidence/siem_settings/risk_config/get",
    )
    def get_entity_risk_config(self) -> EntityRiskConfig:
        """Retrieves UEBA entity risk scoring configuration."""
        return self._get_entity_risk_config_wf.execute()

    @capability(
        capability_id="siem.tenant.get",
        name="Get Tenant Instance Details",
        description="Retrieves the root tenant instance record: state, URLs and feature flags (it does not include identity providers; see identity.iam.bindings).",
        category="siem_settings",
        mcp_tool_name="get_tenant_instance",
        composed=False,
        evidence_path="evidence/siem_settings/tenant/get",
    )
    def get_tenant_instance(self) -> TenantInstanceDetails:
        """Retrieves root tenant instance details and configuration flags."""
        return self._get_tenant_instance_wf.execute()

    @capability(
        capability_id="tenant.posture.audit",
        name="Audit Complete Tenant Configuration Posture",
        description="Audits tenant configuration posture across root instance, Gemini AI triage, UEBA risk scoring, pipelines, SOAR global settings, and SOC topography.",
        category="siem_settings",
        mcp_tool_name="audit_tenant_posture",
        composed=True,
        uses=(
            "siem.tenant.get",
            "siem.agent_settings.get",
            "siem.risk_config.get",
            "siem.managed_domains.get",
            "pipeline.search",
            "soar.company.get",
            "soar.data_retention.get",
            "soar.email_settings.get",
            "soar.support_settings.get",
            "case_config.alert_grouping.settings.get",
            "case_config.title_settings.get",
            "soar.soc_role.list",
            "soar.environment.search",
            "soar.remote_agent.search",
            "soar.network.search",
            "soar.domain.search",
            "soar.custom_list.search",
        ),
        evidence_path="evidence/tenant_settings/audit",
    )
    def audit_tenant_posture(self) -> Dict[str, Any]:
        """Audits complete tenant configuration posture across SIEM, SOAR, RBAC, and topography."""
        from secops_engine_sdk.engine.workflows.tenant_settings_audit import generate_tenant_settings_report

        return generate_tenant_settings_report(self)

    @property
    def _identity_governance_wf(self) -> IdentityGovernanceWorkflow:
        if not hasattr(self, "_identity_governance_workflow_instance") or self._identity_governance_workflow_instance is None:
            self._identity_governance_workflow_instance = IdentityGovernanceWorkflow(self.adapter)
        return self._identity_governance_workflow_instance

    @capability(
        capability_id="identity.iam.bindings",
        name="Audit GCP IAM Bindings for Chronicle",
        description="Inspects project IAM policy for predefined Chronicle roles and custom role assignments.",
        category="identity",
        mcp_tool_name="get_chronicle_iam_bindings",
        composed=False,
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/identity/iam_bindings",
    )
    def get_chronicle_iam_bindings(
        self,
        project_id: Optional[str] = None,
    ) -> List[ChronicleIamRoleBinding]:
        """Audits project GCP IAM policy for default and custom Chronicle roles."""
        return self._identity_governance_wf.get_chronicle_iam_bindings(project_id=project_id)

    @capability(
        capability_id="identity.custom_roles.list",
        name="List Custom GCP IAM Roles with Chronicle Permissions",
        description="Discovers custom GCP IAM roles within the project granting chronicle.* permissions.",
        category="identity",
        mcp_tool_name="get_chronicle_custom_roles",
        composed=False,
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/identity/custom_roles",
    )
    def get_chronicle_custom_roles(
        self,
        project_id: Optional[str] = None,
    ) -> List[ChronicleCustomRole]:
        """Lists custom GCP IAM roles within the project granting chronicle.* permissions."""
        return self._identity_governance_wf.get_chronicle_custom_roles(project_id=project_id)

    @capability(
        capability_id="identity.inventory.report",
        name="Fetch SecOps Inventory Identity Governance Report",
        description="Retrieves identity access insights and workforce pool assignments from SecOps Inventory.",
        category="identity",
        mcp_tool_name="fetch_inventory_identity_report",
        composed=False,
        kind="query",
        cardinality="single",
        evidence_path="evidence/identity/inventory_report",
    )
    def fetch_inventory_identity_report(
        self,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Retrieves identity access insights from the configured SecOps Inventory service."""
        return self._identity_governance_wf.fetch_inventory_identity_report(
            tenant_id=tenant_id,
        )

    def generate_identity_governance_report(
        self,
        project_id: Optional[str] = None,
    ) -> IdentityGovernanceReport:
        """Generates a complete Identity Governance report combining IAM bindings, custom roles, and inventory data."""
        return self._identity_governance_wf.generate_governance_report(
            project_id=project_id,
        )

    @capability(
        capability_id="tenant.profile.identity_fidelity",
        name="Profile Tenant UDM Identity Fidelity Density",
        description="Executes native GoogleSQL pipe aggregation against live events to measure distinct user identity density per log type.",
        category="tenant_profiling",
        mcp_tool_name="get_identity_fidelity",
        composed=True,
        uses=("dashboard.execute_query",),
        evidence_path="evidence/tenant_profiling/identity_fidelity",
    )
    def get_identity_fidelity(self, days: int = 7, limit: int = 50) -> List[IdentityFidelityMetric]:
        """Profiles the population density of distinct user identity keys across all active log types."""
        return self._tenant_profiling_wf.get_identity_fidelity(days=days, limit=limit)

    @capability(
        capability_id="tenant.profile.graph_lineage",
        name="Profile Tenant Entity Graph Lineage & Longevity",
        description="Executes native GoogleSQL pipe aggregation against live graph table to map entity resolution provenance and longevity.",
        category="tenant_profiling",
        mcp_tool_name="get_entity_graph_lineage",
        composed=True,
        uses=("dashboard.execute_query",),
        evidence_path="evidence/tenant_profiling/graph_lineage",
    )
    def get_entity_graph_lineage(self, days: int = 7, limit: int = 50) -> List[EntityGraphSource]:
        """Profiles the provenance, vendors, products, and longevity of entity graph bindings."""
        return self._tenant_profiling_wf.get_entity_graph_lineage(days=days, limit=limit)

    @capability(
        capability_id="tenant.profile.volume_pareto",
        name="Profile Tenant Telemetry Volume Pareto",
        description="Executes native GoogleSQL pipe aggregation against live events to rank log sources by raw ingestion volume.",
        category="tenant_profiling",
        mcp_tool_name="get_log_source_volume_pareto",
        composed=True,
        uses=("dashboard.execute_query",),
        evidence_path="evidence/tenant_profiling/volume_pareto",
    )
    def get_log_source_volume_pareto(self, days: int = 7, limit: int = 50) -> List[LogSourceVolumeMetric]:
        """Profiles total event volume and ingestion temporal bounds per log source."""
        return self._tenant_profiling_wf.get_log_source_volume_pareto(days=days, limit=limit)

    @capability(
        capability_id="tenant.profile.generate",
        name="Generate Comprehensive Tenant Telemetry Profile",
        description="Executes deep tenant cartography across graph, identity, and volume to synthesize an attested tenant telemetry profile.",
        category="tenant_profiling",
        mcp_tool_name="generate_tenant_telemetry_profile",
        composed=True,
        uses=(
            "tenant.profile.identity_fidelity",
            "tenant.profile.graph_lineage",
            "tenant.profile.volume_pareto",
            "dashboard.execute_query",
        ),
        evidence_path="evidence/tenant_profiling/generate",
    )
    def generate_tenant_telemetry_profile(self, days: int = 7, limit: int = 50) -> TenantTelemetryProfile:
        """Executes full tenant survey and synthesizes an Attested TenantTelemetryProfile."""
        return self._tenant_profiling_wf.generate_tenant_telemetry_profile(days=days, limit=limit)

    def export_attested_computation_markdown(
        self, profile: TenantTelemetryProfile, output_path: Optional[str] = None
    ) -> str:
        """Formats the profile as an Open Knowledge Format (OKF v0.2) Attested Computation document."""
        return self._tenant_profiling_wf.export_attested_computation_markdown(profile, output_path=output_path)
