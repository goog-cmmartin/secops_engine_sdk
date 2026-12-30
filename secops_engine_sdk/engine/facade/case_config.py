"""Engine mixin: SOAR case configuration (grouping rules, fields, close definitions, views)."""



from secops_engine_sdk.engine.domain import (
    CaseTagDefinitionBatch,
    CaseStageDefinitionBatch,
    CaseCloseDefinitionBatch,
    CaseCloseDynamicParameterBatch,
    CaseTitleSettingsBatch,
    CaseViewDetail,
    CaseViewBatch,
    CustomFieldDetail,
    CustomFieldBatch,
    CalculatedFieldDetail,
    CalculatedFieldBatch,
    AlertGroupingRuleDetail,
    AlertGroupingRuleBatch,
    AlertGroupingSettingsBatch,
)
from secops_engine_sdk.engine.workflows.case_config import (
    GetAlertGroupingRuleWorkflow,
    GetAlertGroupingSettingsWorkflow,
    GetCalculatedFieldWorkflow,
    GetCaseTitleSettingsWorkflow,
    GetCaseViewWorkflow,
    GetCustomFieldWorkflow,
    ListCaseCloseDefinitionsWorkflow,
    ListCaseCloseDynamicParametersWorkflow,
    ListCaseStageDefinitionsWorkflow,
    SearchAlertGroupingRulesWorkflow,
    SearchCalculatedFieldsWorkflow,
    SearchCaseTagDefinitionsWorkflow,
    SearchCaseViewsWorkflow,
    SearchCustomFieldsWorkflow,
)
from secops_engine_sdk.engine.facade._base import capability


class CaseConfigMixin:
    """SOAR case configuration (grouping rules, fields, close definitions, views)."""

    _WORKFLOWS = {
        "_search_case_tags_wf": lambda e: SearchCaseTagDefinitionsWorkflow(e.adapter),
        "_list_case_stages_wf": lambda e: ListCaseStageDefinitionsWorkflow(e.adapter),
        "_list_case_close_defs_wf": lambda e: ListCaseCloseDefinitionsWorkflow(e.adapter),
        "_list_case_close_params_wf": lambda e: ListCaseCloseDynamicParametersWorkflow(e.adapter),
        "_get_case_title_settings_wf": lambda e: GetCaseTitleSettingsWorkflow(e.adapter),
        "_search_case_views_wf": lambda e: SearchCaseViewsWorkflow(e.adapter),
        "_get_case_view_wf": lambda e: GetCaseViewWorkflow(e.adapter),
        "_search_custom_fields_wf": lambda e: SearchCustomFieldsWorkflow(e.adapter),
        "_get_custom_field_wf": lambda e: GetCustomFieldWorkflow(e.adapter),
        "_search_calculated_fields_wf": lambda e: SearchCalculatedFieldsWorkflow(e.adapter),
        "_get_calculated_field_wf": lambda e: GetCalculatedFieldWorkflow(e.adapter),
        "_search_alert_grouping_rules_wf": lambda e: SearchAlertGroupingRulesWorkflow(e.adapter),
        "_get_alert_grouping_rule_wf": lambda e: GetAlertGroupingRuleWorkflow(e.adapter),
        "_get_alert_grouping_settings_wf": lambda e: GetAlertGroupingSettingsWorkflow(e.adapter),
    }

    @capability(
        capability_id="case_config.tag.search",
        name="Search Case Tag Definitions",
        description="Discovers and filters case tag classification rules and criteria.",
        category="case_config",
        mcp_tool_name="search_case_tag_definitions",
        composed=False,
        evidence_path="evidence/case_config/tags/search",
    )
    def search_case_tag_definitions(
        self,
        query: str = "",
        match_criteria: str = "ALL",
        limit: int = 100,
    ) -> CaseTagDefinitionBatch:
        """Discovers and filters case tag classification rules."""
        return self._search_case_tags_wf.execute(
            query=query,
            match_criteria=match_criteria,
            limit=limit,
        )

    @capability(
        capability_id="case_config.stage.list",
        name="List Case Stage Definitions",
        description="Lists ordered SOC case lifecycle pipeline stages.",
        category="case_config",
        mcp_tool_name="list_case_stage_definitions",
        composed=False,
        # Explicit: tenant configuration catalog (sized by tenant config, not event volume);
        # agents need the full list, so it is bounded rather than filter-gated.
        cardinality="bounded",
        evidence_path="evidence/case_config/stages/list",
    )
    def list_case_stage_definitions(self, limit: int = 100) -> CaseStageDefinitionBatch:
        """Lists ordered SOC case lifecycle pipeline stage definitions."""
        return self._list_case_stages_wf.execute(limit=limit)

    @capability(
        capability_id="case_config.close_definition.list",
        name="List Case Close Definitions",
        description="Catalogs predefined close reasons and root causes for closing cases.",
        category="case_config",
        mcp_tool_name="list_case_close_definitions",
        composed=False,
        # Explicit: tenant configuration catalog (sized by tenant config, not event volume);
        # agents need the full list, so it is bounded rather than filter-gated.
        cardinality="bounded",
        evidence_path="evidence/case_config/close_definitions/list",
    )
    def list_case_close_definitions(self, limit: int = 100) -> CaseCloseDefinitionBatch:
        """Catalogs predefined case close reasons and root causes."""
        return self._list_case_close_defs_wf.execute(limit=limit)

    @capability(
        capability_id="case_config.close_parameter.list",
        name="List Case Close Dynamic Parameters",
        description="Discovers dynamic form fields and custom field schemas required when closing cases.",
        category="case_config",
        mcp_tool_name="list_case_close_dynamic_parameters",
        composed=False,
        # Explicit: tenant configuration catalog (sized by tenant config, not event volume);
        # agents need the full list, so it is bounded rather than filter-gated.
        cardinality="bounded",
        evidence_path="evidence/case_config/close_parameters/list",
    )
    def list_case_close_dynamic_parameters(
        self,
        limit: int = 100,
    ) -> CaseCloseDynamicParameterBatch:
        """Lists dynamic form parameters and custom field schemas for case closure."""
        return self._list_case_close_params_wf.execute(limit=limit)

    @capability(
        capability_id="case_config.title_settings.get",
        name="Get Case Title Naming Rules",
        description="Retrieves priority rules for automated SOAR case naming.",
        category="case_config",
        mcp_tool_name="get_case_title_settings",
        composed=False,
        evidence_path="evidence/case_config/title_settings/get",
    )
    def get_case_title_settings(self) -> CaseTitleSettingsBatch:
        """Retrieves case title formatting priority rules."""
        return self._get_case_title_settings_wf.execute()

    @capability(
        capability_id="case_config.view.search",
        name="Search Case and Alert Views",
        description="Discovers and filters layout view templates for Cases, Alerts, and Detections.",
        category="case_config",
        mcp_tool_name="search_case_views",
        composed=False,
        evidence_path="evidence/case_config/views/search",
    )
    def search_case_views(
        self,
        query: str = "",
        view_type: str = "",
        limit: int = 100,
    ) -> CaseViewBatch:
        """Discovers and filters layout view templates for Cases, Alerts, and Detections."""
        return self._search_case_views_wf.execute(
            query=query,
            view_type=view_type,
            limit=limit,
        )

    @capability(
        capability_id="case_config.view.get",
        name="Case View Deep Inspection",
        description="Retrieves deep inspection of a specific view layout template and widget hierarchy.",
        category="case_config",
        mcp_tool_name="get_case_view",
        composed=False,
        evidence_path="evidence/case_config/views/get",
    )
    def get_case_view(self, view_id: str) -> CaseViewDetail:
        """Retrieves deep inspection of a specific view layout template and widget hierarchy."""
        return self._get_case_view_wf.execute(view_id=view_id)

    @capability(
        capability_id="case_config.custom_field.search",
        name="Search Custom Fields",
        description="Lists and filters custom typed fields across Case and Alert scopes.",
        category="case_config",
        mcp_tool_name="search_custom_fields",
        composed=False,
        evidence_path="evidence/case_config/custom_fields/search",
    )
    def search_custom_fields(
        self,
        query: str = "",
        field_type: str = "",
        scope: str = "",
        limit: int = 100,
    ) -> CustomFieldBatch:
        """Lists and filters custom typed fields across Case and Alert scopes."""
        return self._search_custom_fields_wf.execute(
            query=query,
            field_type=field_type,
            scope=scope,
            limit=limit,
        )

    @capability(
        capability_id="case_config.custom_field.get",
        name="Custom Field Deep Inspection",
        description="Retrieves deep inspection of a single custom field definition and ordered option values.",
        category="case_config",
        mcp_tool_name="get_custom_field",
        composed=False,
        evidence_path="evidence/case_config/custom_fields/get",
    )
    def get_custom_field(self, field_id: str) -> CustomFieldDetail:
        """Retrieves deep inspection of a single custom field definition."""
        return self._get_custom_field_wf.execute(field_id=field_id)

    @capability(
        capability_id="case_config.calculated_field.search",
        name="Search Calculated Fields",
        description="Lists and filters calculated field formula definitions.",
        category="case_config",
        mcp_tool_name="search_calculated_fields",
        composed=False,
        evidence_path="evidence/case_config/calculated_fields/search",
    )
    def search_calculated_fields(
        self,
        query: str = "",
        limit: int = 100,
    ) -> CalculatedFieldBatch:
        """Lists and filters calculated field formula definitions."""
        return self._search_calculated_fields_wf.execute(
            query=query,
            limit=limit,
        )

    @capability(
        capability_id="case_config.calculated_field.get",
        name="Calculated Field Deep Inspection",
        description="Retrieves deep inspection of a single calculated field definition.",
        category="case_config",
        mcp_tool_name="get_calculated_field",
        composed=False,
        evidence_path="evidence/case_config/calculated_fields/get",
    )
    def get_calculated_field(self, definition_id: str) -> CalculatedFieldDetail:
        """Retrieves deep inspection of a single calculated field definition."""
        return self._get_calculated_field_wf.execute(definition_id=definition_id)

    @capability(
        capability_id="case_config.alert_grouping.rule.search",
        name="Search Alert Grouping Rules",
        description="Discovers and filters SOAR alert grouping rules determining case clustering.",
        category="case_config",
        mcp_tool_name="search_alert_grouping_rules",
        composed=False,
        evidence_path="evidence/case_config/alert_grouping/rules/search",
    )
    def search_alert_grouping_rules(
        self,
        query: str = "",
        category: str = "",
        limit: int = 100,
    ) -> AlertGroupingRuleBatch:
        """Discovers and filters SOAR alert grouping rules determining case clustering."""
        return self._search_alert_grouping_rules_wf.execute(
            query=query,
            category=category,
            limit=limit,
        )

    @capability(
        capability_id="case_config.alert_grouping.rule.get",
        name="Alert Grouping Rule Deep Inspection",
        description="Retrieves deep inspection of a single alert grouping rule including entity types and category details.",
        category="case_config",
        mcp_tool_name="get_alert_grouping_rule",
        composed=False,
        evidence_path="evidence/case_config/alert_grouping/rules/get",
    )
    def get_alert_grouping_rule(self, rule_id: str) -> AlertGroupingRuleDetail:
        """Retrieves deep inspection of a single alert grouping rule."""
        return self._get_alert_grouping_rule_wf.execute(rule_id=rule_id)

    @capability(
        capability_id="case_config.alert_grouping.settings.get",
        name="Get Alert Grouping Global Settings",
        description="Retrieves global SOAR alert grouping configuration parameters including timeframes and algorithms.",
        category="case_config",
        mcp_tool_name="get_alert_grouping_settings",
        composed=False,
        evidence_path="evidence/case_config/alert_grouping/settings/get",
    )
    def get_alert_grouping_settings(self) -> AlertGroupingSettingsBatch:
        """Retrieves global SOAR alert grouping configuration parameters."""
        return self._get_alert_grouping_settings_wf.execute()
