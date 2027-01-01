"""Engine mixin: SOAR platform settings."""

from typing import Optional


from secops_engine_sdk.engine.domain import (
    SoarUserDetail,
    SoarUserBatch,
    SocRoleBatch,
    CompanySettingsBatch,
    DataRetentionSettingsBatch,
    EmailSettingsBatch,
    EnvironmentBatch,
    EnvironmentDetail,
    EnvironmentGroupBatch,
    RemoteAgentBatch,
    RemoteAgentDetail,
    SupportSettingsBatch,
    SoarNetworkDetail,
    SoarNetworkBatch,
    SoarDomainDetail,
    SoarDomainBatch,
    SoarCustomListDetail,
    SoarCustomListBatch,
    EmailTemplateDetail,
    EmailTemplateBatch,
    EntitiesBlocklistDetail,
    EntitiesBlocklistBatch,
    SlaDefinitionDetail,
    SlaDefinitionBatch,
    RequestTemplateDetail,
    RequestTemplateBatch,
    SoarIngestionConnectorDetail,
    SoarIngestionConnectorBatch,
    SoarWebhookDetail,
    SoarWebhookBatch,
)
from secops_engine_sdk.engine.workflows.soar_settings import (
    GetCompanySettingsWorkflow,
    GetDataRetentionSettingsWorkflow,
    GetEmailSettingsWorkflow,
    GetEnvironmentWorkflow,
    GetRemoteAgentWorkflow,
    GetSoarUserWorkflow,
    GetSupportSettingsWorkflow,
    ListSocRolesWorkflow,
    SearchEnvironmentGroupsWorkflow,
    SearchEnvironmentsWorkflow,
    SearchRemoteAgentsWorkflow,
    SearchSoarUsersWorkflow,
    SearchSoarNetworksWorkflow,
    GetSoarNetworkWorkflow,
    SearchSoarDomainsWorkflow,
    GetSoarDomainWorkflow,
    SearchSoarCustomListsWorkflow,
    GetSoarCustomListWorkflow,
    SearchEmailTemplatesWorkflow,
    GetEmailTemplateWorkflow,
    SearchEntitiesBlocklistsWorkflow,
    GetEntitiesBlocklistWorkflow,
    SearchSlaDefinitionsWorkflow,
    GetSlaDefinitionWorkflow,
    SearchRequestTemplatesWorkflow,
    GetRequestTemplateWorkflow,
    SearchSoarIngestionConnectorsWorkflow,
    GetSoarIngestionConnectorWorkflow,
    SearchSoarWebhooksWorkflow,
    GetSoarWebhookWorkflow,
)
from secops_engine_sdk.engine.facade._base import capability
from secops_engine_sdk.engine.domain.threat_hunt import CallerIdentity
from secops_engine_sdk.engine.workflows.caller_identity import CallerIdentityWorkflow


class SoarSettingsMixin:
    """SOAR platform settings."""

    _WORKFLOWS = {
        "_caller_identity_wf": lambda e: CallerIdentityWorkflow(e.adapter),
        "_search_soar_users_wf": lambda e: SearchSoarUsersWorkflow(e.adapter),
        "_get_soar_user_wf": lambda e: GetSoarUserWorkflow(e.adapter),
        "_list_soc_roles_wf": lambda e: ListSocRolesWorkflow(e.adapter),
        "_get_company_settings_wf": lambda e: GetCompanySettingsWorkflow(e.adapter),
        "_get_data_retention_settings_wf": lambda e: GetDataRetentionSettingsWorkflow(e.adapter),
        "_search_environments_wf": lambda e: SearchEnvironmentsWorkflow(e.adapter),
        "_get_environment_wf": lambda e: GetEnvironmentWorkflow(e.adapter),
        "_search_environment_groups_wf": lambda e: SearchEnvironmentGroupsWorkflow(e.adapter),
        "_search_remote_agents_wf": lambda e: SearchRemoteAgentsWorkflow(e.adapter),
        "_get_remote_agent_wf": lambda e: GetRemoteAgentWorkflow(e.adapter),
        "_get_email_settings_wf": lambda e: GetEmailSettingsWorkflow(e.adapter),
        "_get_support_settings_wf": lambda e: GetSupportSettingsWorkflow(e.adapter),
        "_search_soar_networks_wf": lambda e: SearchSoarNetworksWorkflow(e.adapter),
        "_get_soar_network_wf": lambda e: GetSoarNetworkWorkflow(e.adapter),
        "_search_soar_domains_wf": lambda e: SearchSoarDomainsWorkflow(e.adapter),
        "_get_soar_domain_wf": lambda e: GetSoarDomainWorkflow(e.adapter),
        "_search_soar_custom_lists_wf": lambda e: SearchSoarCustomListsWorkflow(e.adapter),
        "_get_soar_custom_list_wf": lambda e: GetSoarCustomListWorkflow(e.adapter),
        "_search_email_templates_wf": lambda e: SearchEmailTemplatesWorkflow(e.adapter),
        "_get_email_template_wf": lambda e: GetEmailTemplateWorkflow(e.adapter),
        "_search_entities_blocklists_wf": lambda e: SearchEntitiesBlocklistsWorkflow(e.adapter),
        "_get_entities_blocklist_wf": lambda e: GetEntitiesBlocklistWorkflow(e.adapter),
        "_search_sla_definitions_wf": lambda e: SearchSlaDefinitionsWorkflow(e.adapter),
        "_get_sla_definition_wf": lambda e: GetSlaDefinitionWorkflow(e.adapter),
        "_search_request_templates_wf": lambda e: SearchRequestTemplatesWorkflow(e.adapter),
        "_get_request_template_wf": lambda e: GetRequestTemplateWorkflow(e.adapter),
        "_search_soar_ingestion_connectors_wf": lambda e: SearchSoarIngestionConnectorsWorkflow(e.adapter),
        "_get_soar_ingestion_connector_wf": lambda e: GetSoarIngestionConnectorWorkflow(e.adapter),
        "_search_soar_webhooks_wf": lambda e: SearchSoarWebhooksWorkflow(e.adapter),
        "_get_soar_webhook_wf": lambda e: GetSoarWebhookWorkflow(e.adapter),
    }

    # --- Milestone 6.1: SOAR Settings & Case Data Configuration ---

    @capability(
        capability_id="soar.user.search",
        name="Search SOAR Users",
        description="Discovers and filters SOAR users and external identity profiles.",
        category="soar_settings",
        mcp_tool_name="search_soar_users",
        composed=False,
        evidence_path="evidence/soar_settings/users/search",
    )
    def search_soar_users(
        self,
        query: str = "",
        role_filter: Optional[int] = None,
        limit: int = 100,
    ) -> SoarUserBatch:
        """Searches and filters SOAR users and external identity profiles."""
        return self._search_soar_users_wf.execute(
            query=query,
            role_filter=role_filter,
            limit=limit,
        )

    @capability(
        capability_id="soar.user.get",
        name="Get SOAR User Details",
        description="Retrieves deep profile details of a single SOAR user including roles, permission groups, and environment access.",
        category="soar_settings",
        mcp_tool_name="get_soar_user",
        composed=False,
        evidence_path="evidence/soar_settings/users/get",
    )
    def get_soar_user(self, user_id: str) -> SoarUserDetail:
        """Retrieves deep inspection of a single SOAR user."""
        return self._get_soar_user_wf.execute(user_id=user_id)

    @capability(
        capability_id="soar.soc_role.list",
        name="List SOC Roles",
        description="Lists configured SOC roles and workflow assignment access hierarchy.",
        category="soar_settings",
        mcp_tool_name="list_soc_roles",
        composed=False,
        # Explicit: tenant configuration catalog (sized by tenant config, not event volume);
        # agents need the full list, so it is bounded rather than filter-gated.
        cardinality="bounded",
        evidence_path="evidence/soar_settings/soc_roles/list",
    )
    def list_soc_roles(self, limit: int = 100) -> SocRoleBatch:
        """Lists configured SOC roles and workflow assignment access hierarchy."""
        return self._list_soc_roles_wf.execute(limit=limit)

    @capability(
        capability_id="soar.company.get",
        name="Get Company Rebranding Settings",
        description="Retrieves tenant branding, report customizations, and system email settings.",
        category="soar_settings",
        mcp_tool_name="get_company_settings",
        composed=False,
        evidence_path="evidence/soar_settings/company/get",
    )
    def get_company_settings(self) -> CompanySettingsBatch:
        """Retrieves tenant company rebranding and reporting settings."""
        return self._get_company_settings_wf.execute()

    @capability(
        capability_id="soar.data_retention.get",
        name="Get Data Retention Settings",
        description="Retrieves SOAR data retention configuration and per-environment policy settings.",
        category="soar_settings",
        mcp_tool_name="get_data_retention_settings",
        composed=False,
        evidence_path="evidence/soar_settings/data_retention/get",
    )
    def get_data_retention_settings(self) -> DataRetentionSettingsBatch:
        """Retrieves SOAR data retention configuration and environment policy settings."""
        return self._get_data_retention_settings_wf.execute()

    @capability(
        capability_id="soar.environment.search",
        name="Search Multi-Tenancy Environments",
        description="Discovers and filters multi-tenancy environment boundaries within the SOAR tenant.",
        category="soar_settings",
        mcp_tool_name="search_environments",
        composed=False,
        evidence_path="evidence/soar_settings/environments/search",
    )
    def search_environments(
        self,
        query: str = "",
        limit: int = 100,
    ) -> EnvironmentBatch:
        """Discovers and filters multi-tenancy environments."""
        return self._search_environments_wf.execute(
            query=query if query else None,
            limit=limit,
        )

    @capability(
        capability_id="identity.caller",
        name="Who Am I (Caller Identity)",
        description="Resolves the caller (the verified Application Default Credentials email) or a given email or GUID to its SOAR user: SOAR user GUID (what case assignment and threat hunts expect), full name, SOC roles and environment access. Use it for 'assign to me' and 'my cases'.",
        category="soar_settings",
        mcp_tool_name="get_caller_identity",
        composed=False,
        kind="query",
        cardinality="single",
        evidence_path="evidence/soar_settings/caller_identity",
    )
    def get_caller_identity(self, soar_user: Optional[str] = None) -> CallerIdentity:
        """The caller's SOAR identity, or that of ``soar_user`` (email or GUID). Cached per engine.

        Raises with a clear message when the email cannot be verified or has no SOAR user.
        """
        return self._caller_identity_wf.soar_user(soar_user)

    @capability(
        capability_id="soar.environment.get",
        name="Environment Deep Inspection",
        description="Retrieves deep configuration details of a single multi-tenancy environment.",
        category="soar_settings",
        mcp_tool_name="get_environment",
        composed=False,
        evidence_path="evidence/soar_settings/environments/get",
    )
    def get_environment(self, env_id: str) -> EnvironmentDetail:
        """Retrieves deep configuration of a single multi-tenancy environment."""
        return self._get_environment_wf.execute(env_id=env_id)

    @capability(
        capability_id="soar.environment_group.search",
        name="Search Environment Groups",
        description="Discovers and lists logical groupings of multi-tenancy environments.",
        category="soar_settings",
        mcp_tool_name="search_environment_groups",
        composed=False,
        evidence_path="evidence/soar_settings/environment_groups/search",
    )
    def search_environment_groups(
        self,
        query: str = "",
        limit: int = 100,
    ) -> EnvironmentGroupBatch:
        """Discovers and lists logical groupings of multi-tenancy environments."""
        return self._search_environment_groups_wf.execute(
            query=query if query else None,
            limit=limit,
        )

    @capability(
        capability_id="soar.remote_agent.search",
        name="Search Remote SOAR Agents",
        description="Discovers and filters remote execution agents, bindings, and active health states.",
        category="soar_settings",
        mcp_tool_name="search_remote_agents",
        composed=False,
        evidence_path="evidence/soar_settings/remote_agents/search",
    )
    def search_remote_agents(
        self,
        query: str = "",
        environment: str = "",
        agent_state: str = "",
        limit: int = 100,
    ) -> RemoteAgentBatch:
        """Discovers and filters remote SOAR agents."""
        return self._search_remote_agents_wf.execute(
            query=query if query else None,
            environment=environment if environment else None,
            agent_state=agent_state if agent_state else None,
            limit=limit,
        )

    @capability(
        capability_id="soar.remote_agent.get",
        name="Remote SOAR Agent Deep Inspection",
        description="Retrieves deep configuration of a remote agent including certificates and installer links.",
        category="soar_settings",
        mcp_tool_name="get_remote_agent",
        composed=False,
        evidence_path="evidence/soar_settings/remote_agents/get",
    )
    def get_remote_agent(self, agent_id: str) -> RemoteAgentDetail:
        """Retrieves deep configuration of a single remote agent."""
        return self._get_remote_agent_wf.execute(agent_id=agent_id)

    @capability(
        capability_id="soar.email_settings.get",
        name="Get SOAR Email Transport Settings",
        description="Retrieves composite email transport configuration combining custom SMTP and Google defaults.",
        category="soar_settings",
        mcp_tool_name="get_email_settings",
        composed=False,
        evidence_path="evidence/soar_settings/email_settings/get",
    )
    def get_email_settings(self) -> EmailSettingsBatch:
        """Retrieves composite email transport configuration."""
        return self._get_email_settings_wf.execute()

    @capability(
        capability_id="soar.support_settings.get",
        name="Get Google Support Access Settings",
        description="Retrieves Google Support access delegation parameters including roles, environments, and expiry.",
        category="soar_settings",
        mcp_tool_name="get_support_settings",
        composed=False,
        evidence_path="evidence/soar_settings/support_settings/get",
    )
    def get_support_settings(self) -> SupportSettingsBatch:
        """Retrieves Google Support access delegation properties."""
        return self._get_support_settings_wf.execute()

    @capability(
        capability_id="soar.network.search",
        name="Search SOAR Networks",
        description="Discovers and filters customer-defined CIDR network address ranges and environment mappings.",
        category="soar_settings",
        mcp_tool_name="search_soar_networks",
        composed=False,
        evidence_path="evidence/soar_settings/networks/search",
    )
    def search_soar_networks(
        self,
        query: str = "",
        environment: str = "",
        limit: int = 100,
    ) -> SoarNetworkBatch:
        """Discovers and filters customer-defined CIDR network address ranges."""
        return self._search_soar_networks_wf.execute(
            query=query if query else None,
            environment=environment if environment else None,
            limit=limit,
        )

    @capability(
        capability_id="soar.network.get",
        name="SOAR Network Deep Inspection",
        description="Retrieves complete configuration for a single customer-defined CIDR network.",
        category="soar_settings",
        mcp_tool_name="get_soar_network",
        composed=False,
        evidence_path="evidence/soar_settings/networks/get",
    )
    def get_soar_network(self, network_id: str) -> SoarNetworkDetail:
        """Retrieves deep configuration of a single customer-defined CIDR network."""
        return self._get_soar_network_wf.execute(network_id=network_id)

    @capability(
        capability_id="soar.domain.search",
        name="Search SOAR Domains",
        description="Discovers and filters customer-approved domain names and environment mappings.",
        category="soar_settings",
        mcp_tool_name="search_soar_domains",
        composed=False,
        evidence_path="evidence/soar_settings/domains/search",
    )
    def search_soar_domains(
        self,
        query: str = "",
        environment: str = "",
        limit: int = 100,
    ) -> SoarDomainBatch:
        """Discovers and filters approved customer domain names."""
        return self._search_soar_domains_wf.execute(
            query=query if query else None,
            environment=environment if environment else None,
            limit=limit,
        )

    @capability(
        capability_id="soar.domain.get",
        name="SOAR Domain Deep Inspection",
        description="Retrieves complete configuration for a single approved customer domain.",
        category="soar_settings",
        mcp_tool_name="get_soar_domain",
        composed=False,
        evidence_path="evidence/soar_settings/domains/get",
    )
    def get_soar_domain(self, domain_id: str) -> SoarDomainDetail:
        """Retrieves deep configuration of a single approved customer domain."""
        return self._get_soar_domain_wf.execute(domain_id=domain_id)

    @capability(
        capability_id="soar.custom_list.search",
        name="Search SOAR Custom Lists",
        description="Discovers and filters SOAR custom key-value style retention lists by query, category, and environment.",
        category="soar_settings",
        mcp_tool_name="search_soar_custom_lists",
        composed=False,
        evidence_path="evidence/soar_settings/custom_lists/search",
    )
    def search_soar_custom_lists(
        self,
        query: str = "",
        category: str = "",
        environment: str = "",
        limit: int = 100,
    ) -> SoarCustomListBatch:
        """Discovers and filters SOAR custom list key-value retention entries."""
        return self._search_soar_custom_lists_wf.execute(
            query=query if query else None,
            category=category if category else None,
            environment=environment if environment else None,
            limit=limit,
        )

    @capability(
        capability_id="soar.custom_list.get",
        name="SOAR Custom List Deep Inspection",
        description="Retrieves complete configuration for a single SOAR custom list record.",
        category="soar_settings",
        mcp_tool_name="get_soar_custom_list",
        composed=False,
        evidence_path="evidence/soar_settings/custom_lists/get",
    )
    def get_soar_custom_list(self, list_id: str) -> SoarCustomListDetail:
        """Retrieves deep configuration of a single SOAR custom list entry."""
        return self._get_soar_custom_list_wf.execute(list_id=list_id)

    @capability(
        capability_id="soar.email_template.search",
        name="Search Email Templates",
        description="Discovers and filters plain text and HTML email templates used in SOAR playbooks.",
        category="soar_settings",
        mcp_tool_name="search_email_templates",
        composed=False,
        evidence_path="evidence/soar_settings/email_templates/search",
    )
    def search_email_templates(
        self,
        query: str = "",
        template_type: str = "",
        environment: str = "",
        limit: int = 100,
    ) -> EmailTemplateBatch:
        """Discovers and filters email templates (plain text and HTML)."""
        return self._search_email_templates_wf.execute(
            query=query if query else None,
            template_type=template_type if template_type else None,
            environment=environment if environment else None,
            limit=limit,
        )

    @capability(
        capability_id="soar.email_template.get",
        name="Email Template Deep Inspection",
        description="Retrieves complete email template definition including markup and body content.",
        category="soar_settings",
        mcp_tool_name="get_email_template",
        composed=False,
        evidence_path="evidence/soar_settings/email_templates/get",
    )
    def get_email_template(self, template_id: str) -> EmailTemplateDetail:
        """Retrieves deep configuration and content of a single email template."""
        return self._get_email_template_wf.execute(template_id=template_id)

    @capability(
        capability_id="soar.entities_blocklist.search",
        name="Search Entities Blocklist",
        description="Discovers and filters entity extraction noise-reduction blocklists.",
        category="soar_settings",
        mcp_tool_name="search_entities_blocklists",
        composed=False,
        evidence_path="evidence/soar_settings/entities_blocklists/search",
    )
    def search_entities_blocklists(
        self,
        query: str = "",
        entity_type: str = "",
        environment: str = "",
        limit: int = 100,
    ) -> EntitiesBlocklistBatch:
        """Discovers and filters entity noise-reduction blocklist rules."""
        return self._search_entities_blocklists_wf.execute(
            query=query if query else None,
            entity_type=entity_type if entity_type else None,
            environment=environment if environment else None,
            limit=limit,
        )

    @capability(
        capability_id="soar.entities_blocklist.get",
        name="Entities Blocklist Deep Inspection",
        description="Retrieves complete configuration for a single entity blocklist entry.",
        category="soar_settings",
        mcp_tool_name="get_entities_blocklist",
        composed=False,
        evidence_path="evidence/soar_settings/entities_blocklists/get",
    )
    def get_entities_blocklist(self, blocklist_id: str) -> EntitiesBlocklistDetail:
        """Retrieves deep configuration of a single entity blocklist entry."""
        return self._get_entities_blocklist_wf.execute(blocklist_id=blocklist_id)

    @capability(
        capability_id="soar.sla_definition.search",
        name="Search SLA Definitions",
        description="Discovers and filters Service Level Agreement definitions across stages and priorities.",
        category="soar_settings",
        mcp_tool_name="search_sla_definitions",
        composed=False,
        evidence_path="evidence/soar_settings/sla_definitions/search",
    )
    def search_sla_definitions(
        self,
        query: str = "",
        sla_type: str = "",
        environment: str = "",
        limit: int = 100,
    ) -> SlaDefinitionBatch:
        """Discovers and filters Service Level Agreement definitions."""
        return self._search_sla_definitions_wf.execute(
            query=query if query else None,
            sla_type=sla_type if sla_type else None,
            environment=environment if environment else None,
            limit=limit,
        )

    @capability(
        capability_id="soar.sla_definition.get",
        name="SLA Definition Deep Inspection",
        description="Retrieves complete SLA parameters for a single SLA rule.",
        category="soar_settings",
        mcp_tool_name="get_sla_definition",
        composed=False,
        evidence_path="evidence/soar_settings/sla_definitions/get",
    )
    def get_sla_definition(self, sla_id: str) -> SlaDefinitionDetail:
        """Retrieves deep configuration of a single SLA definition."""
        return self._get_sla_definition_wf.execute(sla_id=sla_id)

    @capability(
        capability_id="soar.request_template.search",
        name="Search Request Templates",
        description="Discovers and filters SOAR manual case request form templates.",
        category="soar_settings",
        mcp_tool_name="search_request_templates",
        composed=False,
        evidence_path="evidence/soar_settings/request_templates/search",
    )
    def search_request_templates(
        self,
        query: str = "",
        environment: str = "",
        limit: int = 100,
    ) -> RequestTemplateBatch:
        """Discovers and filters manual case request form templates."""
        return self._search_request_templates_wf.execute(
            query=query if query else None,
            environment=environment if environment else None,
            limit=limit,
        )

    @capability(
        capability_id="soar.request_template.get",
        name="Request Template Deep Inspection",
        description="Retrieves complete form field definitions and options for a single request template.",
        category="soar_settings",
        mcp_tool_name="get_request_template",
        composed=False,
        evidence_path="evidence/soar_settings/request_templates/get",
    )
    def get_request_template(self, template_id: str) -> RequestTemplateDetail:
        """Retrieves deep configuration and field definitions of a single request template."""
        return self._get_request_template_wf.execute(template_id=template_id)

    @capability(
        capability_id="soar.ingestion_connector.search",
        name="Search Ingestion Connectors",
        description="Discovers and filters configured SOAR ingestion connector instances across integrations.",
        category="soar_settings",
        mcp_tool_name="search_soar_ingestion_connectors",
        composed=False,
        evidence_path="evidence/soar_settings/ingestion_connectors/search",
    )
    def search_soar_ingestion_connectors(
        self,
        query: str = "",
        integration: str = "-",
        connector_id: str = "-",
        environment: str = "",
        enabled_only: bool = False,
        limit: int = 100,
    ) -> SoarIngestionConnectorBatch:
        """Discovers and filters configured SOAR ingestion connector instances across integrations."""
        return self._search_soar_ingestion_connectors_wf.execute(
            query=query if query else None,
            integration=integration,
            connector_id=connector_id,
            environment=environment if environment else None,
            enabled_only=enabled_only,
            limit=limit,
        )

    @capability(
        capability_id="soar.ingestion_connector.get",
        name="Ingestion Connector Deep Inspection",
        description="Retrieves complete configuration for a single SOAR ingestion connector instance.",
        category="soar_settings",
        mcp_tool_name="get_soar_ingestion_connector",
        composed=False,
        evidence_path="evidence/soar_settings/ingestion_connectors/get",
    )
    def get_soar_ingestion_connector(
        self,
        instance_id: str,
        integration: str = "-",
        connector_id: str = "-",
    ) -> SoarIngestionConnectorDetail:
        """Retrieves deep configuration of a single SOAR ingestion connector instance."""
        return self._get_soar_ingestion_connector_wf.execute(
            instance_id=instance_id,
            integration=integration,
            connector_id=connector_id,
        )

    @capability(
        capability_id="soar.webhook.search",
        name="Search SOAR Webhooks",
        description="Discovers and filters configured SOAR event ingestion webhooks.",
        category="soar_settings",
        mcp_tool_name="search_soar_webhooks",
        composed=False,
        evidence_path="evidence/soar_settings/webhooks/search",
    )
    def search_soar_webhooks(
        self,
        query: str = "",
        environment: str = "",
        enabled_only: bool = False,
        limit: int = 100,
    ) -> SoarWebhookBatch:
        """Discovers and filters configured SOAR event ingestion webhooks."""
        return self._search_soar_webhooks_wf.execute(
            query=query if query else None,
            environment=environment if environment else None,
            enabled_only=enabled_only,
            limit=limit,
        )

    @capability(
        capability_id="soar.webhook.get",
        name="SOAR Webhook Deep Inspection",
        description="Retrieves complete configuration and schema mapping for a single SOAR event ingestion webhook.",
        category="soar_settings",
        mcp_tool_name="get_soar_webhook",
        composed=False,
        evidence_path="evidence/soar_settings/webhooks/get",
    )
    def get_soar_webhook(self, webhook_id: str) -> SoarWebhookDetail:
        """Retrieves deep configuration and JSON schema mapping of a single SOAR event ingestion webhook."""
        return self._get_soar_webhook_wf.execute(webhook_id=webhook_id)
