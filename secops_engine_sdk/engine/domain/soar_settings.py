"""SOAR settings and case data configuration."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from typing import Any, Dict, List, Optional
from secops_engine_sdk.engine.domain.common import (
    UniversalBatchMixin,
)


# --- Milestone 6.1: SOAR Settings & Case Data Configuration ---


@dataclass
class SoarUserSummary:
    """Summary of a local/external SOAR user representation."""
    id: str
    name: str
    user_full_name: str
    first_name: str
    last_name: str
    email: str
    login_identifier: str
    provider_name: str
    user_type: str
    account_state: str
    last_login_time: Optional[str] = None
    soc_roles: List[int] = field(default_factory=list)
    permission_groups: List[Dict[str, str]] = field(default_factory=list)
    has_all_environments_access: bool = False
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SoarUserDetail:
    """Deep inspection of a single SOAR user."""
    summary: SoarUserSummary
    environments_json: str
    allowed_platforms: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SoarUserBatch(UniversalBatchMixin):
    """Batch of SOAR users with pagination metadata."""
    users: List[SoarUserSummary]
    total_count: int
    next_page_token: Optional[str] = None
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class SocRoleSummary:
    """Summary of a SOC role used for case and task assignment."""
    id: str
    name: str
    display_name: str
    additional_roles_access: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SocRoleBatch(UniversalBatchMixin):
    """Batch of SOC roles."""
    roles: List[SocRoleSummary]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class CompanySettingProperty:
    """Company / Rebranding setting property."""
    name: str
    property_key: str
    display_name: str
    value: str
    type: str
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CompanySettingsBatch(UniversalBatchMixin):
    """Batch of company rebranding settings."""
    properties: List[CompanySettingProperty]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class CaseTagDefinitionSummary:
    """Summary of a case tag definition rule."""
    id: str
    name: str
    display_name: str
    match_criteria: str
    comparison_type: str
    priority: int
    can_be_case_title: bool = False
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CaseTagDefinitionBatch(UniversalBatchMixin):
    """Batch of case tag definitions with pagination metadata."""
    tags: List[CaseTagDefinitionSummary]
    total_count: int
    next_page_token: Optional[str] = None
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class CaseStageDefinitionSummary:
    """Summary of an ordered SOC case lifecycle stage."""
    id: str
    name: str
    display_name: str
    order: int
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CaseStageDefinitionBatch(UniversalBatchMixin):
    """Batch of case stage definitions."""
    stages: List[CaseStageDefinitionSummary]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class CaseCloseDefinitionSummary:
    """Summary of a predefined case close reason and root cause."""
    id: str
    name: str
    close_reason: str
    root_cause: str
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CaseCloseDefinitionBatch(UniversalBatchMixin):
    """Batch of case close definitions."""
    definitions: List[CaseCloseDefinitionSummary]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class CaseCloseDynamicParameterSummary:
    """Summary of dynamic parameter and related custom field schema for case closure."""
    id: str
    form_type: str
    order: int
    related_custom_field_id: str
    custom_field_display_name: str
    custom_field_type: str
    allowed_values: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CaseCloseDynamicParameterBatch(UniversalBatchMixin):
    """Batch of dynamic close case form parameters."""
    parameters: List[CaseCloseDynamicParameterSummary]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class CaseTitleSettingProperty:
    """Case title naming rule property."""
    name: str
    property_key: str
    display_name: str
    value: str
    type: str
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CaseTitleSettingsBatch(UniversalBatchMixin):
    """Batch of case title naming properties."""
    properties: List[CaseTitleSettingProperty]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


# --- Milestone 6.2: Views, Custom Fields & Calculated Fields ---

@dataclass
class ViewWidgetMetadata:
    """Metadata for a view widget."""
    id: str
    identifier: str
    title: str
    width: str
    order: int
    description: str
    type: str
    template_identifier: str = ""
    present_if_empty: bool = False
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ViewWidget:
    """Widget layout and configuration inside a view."""
    metadata: ViewWidgetMetadata
    config: Dict[str, Any] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CaseViewSummary:
    """Summary of a case/alert layout view template."""
    id: str
    name: str
    display_name: str
    identifier: str
    type: Optional[str] = None
    is_default: Optional[bool] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CaseViewDetail:
    """Deep inspection of a case/alert layout view template."""
    summary: CaseViewSummary
    widgets: List[ViewWidget] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CaseViewBatch(UniversalBatchMixin):
    """Batch of case/alert layout views with pagination metadata."""
    views: List[CaseViewSummary]
    total_count: int
    next_page_token: Optional[str] = None
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class CustomFieldSummary:
    """Summary of a custom typed field."""
    id: str
    name: str
    display_name: str
    type: str
    scopes: str
    values: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CustomFieldDetail:
    """Deep inspection of a custom field definition."""
    summary: CustomFieldSummary
    ordered_values: List[Dict[str, Any]] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CustomFieldBatch(UniversalBatchMixin):
    """Batch of custom fields with pagination metadata."""
    custom_fields: List[CustomFieldSummary]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class CalculatedFieldSummary:
    """Summary of a calculated field formula definition."""
    id: str
    name: str
    target_field: str
    formula: str
    enabled: bool = True
    description: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CalculatedFieldDetail:
    """Deep inspection of a calculated field definition."""
    summary: CalculatedFieldSummary
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CalculatedFieldBatch(UniversalBatchMixin):
    """Batch of calculated field definitions."""
    definitions: List[CalculatedFieldSummary]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


# --- Milestone 6.3: Alert Grouping & General SOAR Settings ---

@dataclass
class AlertGroupingCategoryDetail:
    """Specific alert type or product category detail in an alert grouping rule."""
    identifier: str
    display_name: str


@dataclass
class AlertGroupingRuleSummary:
    """Summary of an alert grouping rule."""
    id: str
    name: str
    category: str
    grouping_type: str
    entity_types: List[str] = field(default_factory=list)
    category_details_count: int = 0
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AlertGroupingRuleDetail:
    """Deep inspection of an alert grouping rule."""
    summary: AlertGroupingRuleSummary
    category_details: List[AlertGroupingCategoryDetail] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AlertGroupingRuleBatch(UniversalBatchMixin):
    """Batch of alert grouping rules."""
    rules: List[AlertGroupingRuleSummary]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class AlertGroupingSettingProperty:
    """Alert grouping global configuration setting property."""
    name: str
    property_key: str
    display_name: str
    value: str
    type: str
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AlertGroupingSettingsBatch(UniversalBatchMixin):
    """Batch of alert grouping global settings."""
    properties: List[AlertGroupingSettingProperty]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class DataRetentionSettingProperty:
    """Data retention configuration setting property."""
    name: str
    property_key: str
    display_name: str
    value: str
    type: str
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DataRetentionSettingsBatch(UniversalBatchMixin):
    """Batch of data retention configuration properties."""
    properties: List[DataRetentionSettingProperty]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class EnvironmentSummary:
    """Summary of a SOAR multi-tenancy environment boundary."""
    id: str
    name: str
    display_name: str
    retention_duration: int
    system: bool
    weight: int
    aliases: List[str] = field(default_factory=list)
    data_access_scopes: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class EnvironmentDetail:
    """Deep inspection of a single multi-tenancy environment."""
    summary: EnvironmentSummary
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class EnvironmentBatch(UniversalBatchMixin):
    """Batch of multi-tenancy environments."""
    environments: List[EnvironmentSummary]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class EnvironmentGroupSummary:
    """Logical grouping of multi-tenancy environments."""
    id: str
    name: str
    display_name: str
    environments: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class EnvironmentGroupBatch(UniversalBatchMixin):
    """Batch of environment groups."""
    groups: List[EnvironmentGroupSummary]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class RemoteAgentSummary:
    """Summary of a remote SOAR execution agent."""
    id: str
    name: str
    display_name: str
    identifier: str
    environments: List[str]
    agent_state: str
    logging_level: str
    installer_link: str
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RemoteAgentDetail:
    """Deep inspection of a remote agent including certificate and bindings."""
    summary: RemoteAgentSummary
    certificate: str
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RemoteAgentBatch(UniversalBatchMixin):
    """Batch of remote SOAR agents."""
    remote_agents: List[RemoteAgentSummary]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class EmailSettingProperty:
    """Email transport configuration setting property."""
    name: str
    property_key: str
    display_name: str
    value: str
    type: str
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class EmailSettingsBatch(UniversalBatchMixin):
    """Batch of email transport settings combining type and SMTP properties."""
    properties: List[EmailSettingProperty]
    use_custom: bool
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class SupportSettingProperty:
    """Google Support access delegation setting property."""
    name: str
    property_key: str
    display_name: str
    value: str
    type: str
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SupportSettingsBatch(UniversalBatchMixin):
    """Batch of Google Support access delegation properties."""
    properties: List[SupportSettingProperty]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class SoarNetworkSummary:
    """Summary of a customer-defined CIDR network address range."""
    id: str
    name: str
    display_name: str
    address: str
    environments: List[str] = field(default_factory=list)
    priority: int = 0
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SoarNetworkDetail:
    """Deep inspection of a customer-defined CIDR network."""
    summary: SoarNetworkSummary
    raw: Dict[str, Any] = field(default_factory=dict)
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class SoarNetworkBatch(UniversalBatchMixin):
    """Batch of customer-defined CIDR network address ranges."""
    networks: List[SoarNetworkSummary]
    total_count: int
    next_page_token: Optional[str] = None
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class SoarDomainSummary:
    """Summary of an approved customer domain name."""
    id: str
    name: str
    display_name: str
    environments: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SoarDomainDetail:
    """Deep inspection of an approved customer domain name."""
    summary: SoarDomainSummary
    raw: Dict[str, Any] = field(default_factory=dict)
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class SoarDomainBatch(UniversalBatchMixin):
    """Batch of approved customer domain names."""
    domains: List[SoarDomainSummary]
    total_count: int
    next_page_token: Optional[str] = None
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class SoarCustomListSummary:
    """Summary of a SOAR custom list key-value retention entry."""
    id: str
    name: str
    category: str
    entity_identifier: str
    environments: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SoarCustomListDetail:
    """Deep inspection of a SOAR custom list key-value retention entry."""
    summary: SoarCustomListSummary
    raw: Dict[str, Any] = field(default_factory=dict)
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class SoarCustomListBatch(UniversalBatchMixin):
    """Batch of SOAR custom list key-value retention entries."""
    custom_lists: List[SoarCustomListSummary]
    total_count: int
    next_page_token: Optional[str] = None
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class EmailTemplateSummary:
    """Summary of an email template used in SOAR playbooks."""
    id: str
    name: str
    display_name: str
    template_type: str
    author: str
    environments: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class EmailTemplateDetail:
    """Deep inspection of an email template including content body/markup."""
    summary: EmailTemplateSummary
    content: str
    raw: Dict[str, Any] = field(default_factory=dict)
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class EmailTemplateBatch(UniversalBatchMixin):
    """Batch of email templates."""
    email_templates: List[EmailTemplateSummary]
    total_count: int
    next_page_token: Optional[str] = None
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class EntitiesBlocklistSummary:
    """Summary of an entity noise-reduction blocklist rule."""
    id: str
    name: str
    entity_identifier: str
    entity_type: str
    action: str
    environments: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class EntitiesBlocklistDetail:
    """Deep inspection of an entity noise-reduction blocklist rule."""
    summary: EntitiesBlocklistSummary
    raw: Dict[str, Any] = field(default_factory=dict)
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class EntitiesBlocklistBatch(UniversalBatchMixin):
    """Batch of entity noise-reduction blocklist rules."""
    blocklist_entries: List[EntitiesBlocklistSummary]
    total_count: int
    next_page_token: Optional[str] = None
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class SlaDefinitionSummary:
    """Summary of a Service Level Agreement definition."""
    id: str
    name: str
    sla_type: str
    sla_type_values: List[str] = field(default_factory=list)
    sla_period: int = 0
    sla_period_time_unit: str = "MINUTES"
    critical_sla_period: int = 0
    critical_sla_period_time_unit: str = "MINUTES"
    environments: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SlaDefinitionDetail:
    """Deep inspection of a Service Level Agreement definition."""
    summary: SlaDefinitionSummary
    raw: Dict[str, Any] = field(default_factory=dict)
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class SlaDefinitionBatch(UniversalBatchMixin):
    """Batch of Service Level Agreement definitions."""
    sla_definitions: List[SlaDefinitionSummary]
    total_count: int
    next_page_token: Optional[str] = None
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class RequestTemplateFieldDefinition:
    """Typed form field definition within a case request template."""
    name: str
    entity_types: List[str] = field(default_factory=list)
    watermark: str = ""
    field_type: str = "STRING"
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RequestTemplateSummary:
    """Summary of a manual case request form template."""
    id: str
    name: str
    display_name: str
    visual_family: str
    allow_description: bool = False
    environments: List[str] = field(default_factory=list)
    field_count: int = 0
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RequestTemplateDetail:
    """Deep inspection of a manual case request form template including field definitions."""
    summary: RequestTemplateSummary
    event_field_definitions: List[RequestTemplateFieldDefinition] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class RequestTemplateBatch(UniversalBatchMixin):
    """Batch of manual case request form templates."""
    request_templates: List[RequestTemplateSummary]
    total_count: int
    next_page_token: Optional[str] = None
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


# ==============================================================================
# Milestone 6.6: SOAR Settings - Ingestion Connectors & Webhooks
# ==============================================================================

@dataclass
class SoarIngestionConnectorSummary:
    """Summary of a configured SOAR ingestion connector instance."""
    id: str
    name: str
    display_name: str
    identifier: str = ""
    integration: str = ""
    connector_id: str = ""
    connector_definition_name: str = ""
    environment: str = ""
    enabled: bool = False
    remote: bool = False
    interval_seconds: int = 0
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SoarIngestionConnectorDetail:
    """Deep inspection of a SOAR ingestion connector instance."""
    summary: SoarIngestionConnectorSummary
    description: str = ""
    product_field_name: str = ""
    event_field_name: str = ""
    timeout_seconds: str = ""
    integration_version: str = ""
    version: str = ""
    update_available: bool = False
    status: str = "UNKNOWN"
    documentation_link: str = ""
    parameters: List[Dict[str, Any]] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class SoarIngestionConnectorBatch(UniversalBatchMixin):
    """Batch of SOAR ingestion connector instances."""
    connectors: List[SoarIngestionConnectorSummary]
    total_count: int
    next_page_token: Optional[str] = None
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class SoarWebhookSummary:
    """Summary of a SOAR event ingestion webhook."""
    id: str
    name: str
    display_name: str
    environment: str = ""
    enabled: bool = False
    description: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SoarWebhookDetail:
    """Deep inspection of a SOAR event ingestion webhook with schema mapping."""
    summary: SoarWebhookSummary
    webhook_mapping: Dict[str, str] = field(default_factory=dict)
    postfix: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class SoarWebhookBatch(UniversalBatchMixin):
    """Batch of SOAR event ingestion webhooks."""
    webhooks: List[SoarWebhookSummary]
    total_count: int
    next_page_token: Optional[str] = None
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
