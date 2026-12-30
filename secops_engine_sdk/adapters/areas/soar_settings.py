"""Google SecOps adapter: SOAR users, roles, case configuration, and platform settings."""

from typing import Any, Dict, Optional


from secops_engine_sdk.adapters._transport import (
    AdapterTransport,
)


class SoarSettingsApi(AdapterTransport):
    """SOAR users, roles, case configuration, and platform settings."""

    def list_soar_environments(
        self,
        fields: Optional[str] = None,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists SOAR environments and attached Data Access Scopes."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/environments"
        params: Dict[str, Any] = {"pageSize": page_size}
        if fields:
            params["fields"] = fields
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    # --- Milestone 6.1: SOAR Settings & Case Data Configuration ---

    def list_soar_users(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
        filter: Optional[str] = None,
        fields: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists SOAR users and external identity representations."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/legacySoarUsers"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        if filter:
            params["filter"] = filter
        if fields:
            params["fields"] = fields
        return self._request("GET", path, params=params)

    def get_soar_user(self, user_id: str) -> Dict[str, Any]:
        """Retrieves specific SOAR user details."""
        clean_id = self._encode_segment(user_id, "user_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/legacySoarUsers/{clean_id}"
        return self._request("GET", path)

    def list_soc_roles(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists SOC roles and workflow assignment hierarchies."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/socRoles"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_company_settings(self) -> Dict[str, Any]:
        """Retrieves company / rebranding settings properties."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/moduleSettings/CompanySetting/properties"
        return self._request("GET", path)

    def list_case_tag_definitions(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
        filter_expr: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists case tag definitions and classification rules."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/caseTagDefinitions"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        if filter_expr:
            params["filter"] = filter_expr
        return self._request("GET", path, params=params)

    def list_case_stage_definitions(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
        order_by: str = "order",
    ) -> Dict[str, Any]:
        """Lists ordered SOC case lifecycle stage definitions."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/caseStageDefinitions"
        params: Dict[str, Any] = {"pageSize": page_size, "orderBy": order_by}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def list_case_close_definitions(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists predefined case close reasons and root causes."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/caseCloseDefinitions"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def list_case_close_dynamic_parameters(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
        expand: str = "relatedCustomField",
        filter_expr: str = "formType = 'CLOSE_CASE'",
    ) -> Dict[str, Any]:
        """Lists dynamic form parameters for case close dialogs."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/formDynamicParameters"
        params: Dict[str, Any] = {"pageSize": page_size, "expand": expand, "filter": filter_expr}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_case_title_settings(self) -> Dict[str, Any]:
        """Retrieves case title naming rule properties."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/moduleSettings/CaseTitleSettings/properties"
        params: Dict[str, Any] = {"orderBy": "displayName"}
        return self._request("GET", path, params=params)

    # --- Milestone 6.2: Views, Custom Fields & Calculated Fields ---

    def list_views(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists case, alert, and detection overview layout views."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/views"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_view(self, view_id: str) -> Dict[str, Any]:
        """Retrieves deep inspection of a specific layout view template and widgets."""
        clean_id = self._encode_segment(view_id, "view_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/views/{clean_id}"
        return self._request("GET", path)

    def list_custom_fields(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists custom typed fields across Case and Alert scopes."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/customFields"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_custom_field(self, field_id: str) -> Dict[str, Any]:
        """Retrieves deep inspection of a single custom field definition."""
        clean_id = self._encode_segment(field_id, "field_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/customFields/{clean_id}"
        return self._request("GET", path)

    def list_calculated_fields(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists calculated field formula definitions."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/calculatedFieldDefinitions"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_calculated_field(self, definition_id: str) -> Dict[str, Any]:
        """Retrieves deep inspection of a single calculated field definition."""
        clean_id = self._encode_segment(definition_id, "definition_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/calculatedFieldDefinitions/{clean_id}"
        return self._request("GET", path)

    # --- Milestone 6.3: Alert Grouping & General SOAR Settings ---

    def list_alert_grouping_rules(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists alert grouping rules."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/alertGroupingRules"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_alert_grouping_rule(self, rule_id: str) -> Dict[str, Any]:
        """Retrieves deep inspection of a single alert grouping rule."""
        clean_id = self._encode_segment(rule_id, "rule_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/alertGroupingRules/{clean_id}"
        return self._request("GET", path)

    def get_alert_grouping_settings(self) -> Dict[str, Any]:
        """Retrieves global alert grouping module settings properties."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/moduleSettings/AlertGroupingSettings/properties"
        return self._request("GET", path)

    def get_data_retention_settings(self) -> Dict[str, Any]:
        """Retrieves SOAR data retention module settings properties."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/moduleSettings/DataRetention/properties"
        return self._request("GET", path)

    def list_environments(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
        fields: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Discovers multi-tenancy environments in the SOAR tenant."""
        return self.list_soar_environments(
            fields=fields,
            page_size=page_size,
            page_token=page_token,
        )

    def get_environment(self, env_id: str) -> Dict[str, Any]:
        """Retrieves deep configuration of a single multi-tenancy environment."""
        clean_id = self._encode_segment(env_id, "env_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/environments/{clean_id}"
        return self._request("GET", path)

    def list_environment_groups(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Discovers environment group collections."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/environmentGroups"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def list_remote_agents(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
        filter_expr: Optional[str] = None,
        state_filter: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Discovers remote SOAR execution agents and bindings."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/remoteAgents"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        if filter_expr:
            params["filter"] = filter_expr
        elif state_filter:
            esc_state = self._escape_filter_literal(state_filter, "state_filter", quote='"')
            params["filter"] = f'agentState = "{esc_state}"'
        res = self._request("GET", path, params=params)
        return self._expect_dict(res, "list_remote_agents")

    def get_remote_agent(self, agent_id: str) -> Dict[str, Any]:
        """Retrieves deep configuration of a single remote agent."""
        clean_id = self._encode_segment(agent_id, "agent_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/remoteAgents/{clean_id}"
        return self._request("GET", path)

    def get_email_settings_type(self) -> Dict[str, Any]:
        """Retrieves email transport type (custom vs Google default SMTP)."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/moduleSettings/EmailSettingsType/properties"
        return self._request("GET", path)

    def get_email_settings(self) -> Dict[str, Any]:
        """Retrieves email SMTP server and credential configuration properties."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/moduleSettings/EmailSettings/properties"
        return self._request("GET", path)

    def get_support_settings(self) -> Dict[str, Any]:
        """Retrieves Google Support access delegation properties."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/moduleSettings/Support/properties"
        return self._request("GET", path)

    def list_soar_networks(
        self,
        page_size: int = 50,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Discovers customer-defined CIDR network address ranges."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/soarNetworks"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_soar_network(self, network_id: str) -> Dict[str, Any]:
        """Retrieves configuration of a single customer-defined CIDR network."""
        clean_id = self._encode_segment(network_id, "network_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/soarNetworks/{clean_id}"
        return self._request("GET", path)

    def list_soar_domains(
        self,
        page_size: int = 50,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Discovers approved customer domain names."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/soarDomains"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_soar_domain(self, domain_id: str) -> Dict[str, Any]:
        """Retrieves configuration of a single approved customer domain."""
        clean_id = self._encode_segment(domain_id, "domain_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/soarDomains/{clean_id}"
        return self._request("GET", path)

    def list_soar_custom_lists(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Discovers SOAR custom list key-value retention entries."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/customLists"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_soar_custom_list(self, list_id: str) -> Dict[str, Any]:
        """Retrieves configuration of a single SOAR custom list entry."""
        clean_id = self._encode_segment(list_id, "list_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/customLists/{clean_id}"
        return self._request("GET", path)

    def list_email_templates(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Discovers email templates (plain text and HTML)."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/emailTemplates"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_email_template(self, template_id: str) -> Dict[str, Any]:
        """Retrieves complete email template content and parameters."""
        clean_id = self._encode_segment(template_id, "template_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/emailTemplates/{clean_id}"
        return self._request("GET", path)

    def list_entities_blocklists(
        self,
        page_size: int = 50,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Discovers entity noise-reduction blocklist rules."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/entitiesBlocklists"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_entities_blocklist(self, blocklist_id: str) -> Dict[str, Any]:
        """Retrieves configuration of a single entity blocklist rule."""
        clean_id = self._encode_segment(blocklist_id, "blocklist_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/entitiesBlocklists/{clean_id}"
        return self._request("GET", path)

    def list_sla_definitions(
        self,
        page_size: int = 50,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Discovers Service Level Agreement definitions."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/slaDefinitions"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_sla_definition(self, sla_id: str) -> Dict[str, Any]:
        """Retrieves configuration of a single SLA definition."""
        clean_id = self._encode_segment(sla_id, "sla_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/slaDefinitions/{clean_id}"
        return self._request("GET", path)

    def list_request_templates(
        self,
        page_size: int = 50,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Discovers manual case request form templates."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/requestTemplates"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_request_template(self, template_id: str) -> Dict[str, Any]:
        """Retrieves configuration of a single manual case request form template."""
        clean_id = self._encode_segment(template_id, "template_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/requestTemplates/{clean_id}"
        return self._request("GET", path)

    # -------------------------------------------------------------------------
    # Milestone 6.6: SOAR Ingestion Connectors & Webhooks
    # -------------------------------------------------------------------------

    def list_soar_ingestion_connectors(
        self,
        integration: str = "-",
        connector_id: str = "-",
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Discovers configured SOAR ingestion connector instances across integrations."""
        clean_int = self._encode_segment(integration, "integration", allow_wildcard=True)
        clean_conn = self._encode_segment(connector_id, "connector_id", allow_wildcard=True)
        path = (
            f"/v1alpha/projects/{self.project_number}/locations/{self.location}/"
            f"instances/{self.customer_id}/integrations/{clean_int}/connectors/{clean_conn}/connectorInstances"
        )
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_soar_ingestion_connector(
        self,
        instance_id: str,
        integration: str = "-",
        connector_id: str = "-",
    ) -> Dict[str, Any]:
        """Retrieves configuration of a single SOAR ingestion connector instance."""
        clean_id = self._encode_segment(instance_id, "instance_id")
        clean_int = self._encode_segment(integration, "integration", allow_wildcard=True)
        clean_conn = self._encode_segment(connector_id, "connector_id", allow_wildcard=True)
        path = (
            f"/v1alpha/projects/{self.project_number}/locations/{self.location}/"
            f"instances/{self.customer_id}/integrations/{clean_int}/connectors/{clean_conn}/connectorInstances/{clean_id}"
        )
        return self._request("GET", path)

    def list_soar_webhooks(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Discovers configured SOAR event ingestion webhooks."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/webhooks"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_soar_webhook(self, webhook_id: str) -> Dict[str, Any]:
        """Retrieves configuration and JSON schema mapping for a single SOAR webhook."""
        clean_id = self._encode_segment(webhook_id, "webhook_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/webhooks/{clean_id}"
        return self._request("GET", path)
