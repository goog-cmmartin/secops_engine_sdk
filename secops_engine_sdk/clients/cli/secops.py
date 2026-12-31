"""SecOps Workflow Engine CLI Interface.

A clean command-line consumer of the workflow engine primitives.
"""

import argparse

from secops_engine_sdk.clients.cli.commands import cases
from secops_engine_sdk.clients.cli.commands import dashboards
from secops_engine_sdk.clients.cli.commands import data_tables
from secops_engine_sdk.clients.cli.commands import detections
from secops_engine_sdk.clients.cli.commands import governance
from secops_engine_sdk.clients.cli.commands import ingestion
from secops_engine_sdk.clients.cli.commands import operations
from secops_engine_sdk.clients.cli.commands import search
from secops_engine_sdk.clients.cli.commands import soar_automation
from secops_engine_sdk.clients.cli.commands import soar_settings
from secops_engine_sdk.clients.cli.commands import tenant

# Parser builders, in the order commands appear in `secops --help`.
PARSERS = [
    search.add_search_parser,
    search.add_search_stats_parser,
    search.add_search_aggregate_parser,
    search.add_field_values_parser,
    search.add_translate_parser,
    search.add_investigate_parser,
    search.add_entity_search_parser,
    search.add_refine_parser,
    cases.add_case_parser,
    cases.add_alert_parser,
    soar_automation.add_playbook_parser,
    soar_automation.add_integration_parser,
    soar_automation.add_job_parser,
    detections.add_pack_parser,
    detections.add_curated_parser,
    detections.add_detection_parser,
    detections.add_detect_parser,
    soar_automation.add_marketplace_parser,
    dashboards.add_dashboard_parser,
    tenant.add_domain_parser,
    ingestion.add_feed_parser,
    ingestion.add_pipeline_parser,
    ingestion.add_feed_schema_parser,
    ingestion.add_parser_parser,
    ingestion.add_forwarder_parser,
    ingestion.add_import_parser,
    tenant.add_preview_parser,
    tenant.add_rbac_parser,
    tenant.add_enrichment_parser,
    tenant.add_siem_parser,
    cases.add_tina_parser,
    search.add_logs_parser,
    soar_settings.add_soar_users_parser,
    soar_settings.add_soar_user_get_parser,
    soar_settings.add_soar_roles_parser,
    soar_settings.add_soar_company_settings_parser,
    soar_settings.add_soar_data_retention_parser,
    soar_settings.add_soar_environments_parser,
    soar_settings.add_soar_environment_get_parser,
    soar_settings.add_soar_environment_groups_parser,
    soar_settings.add_soar_remote_agents_parser,
    soar_settings.add_soar_remote_agent_get_parser,
    soar_settings.add_soar_email_settings_parser,
    soar_settings.add_soar_support_settings_parser,
    soar_settings.add_soar_networks_parser,
    soar_settings.add_soar_network_get_parser,
    soar_settings.add_soar_domains_parser,
    soar_settings.add_soar_domain_get_parser,
    soar_settings.add_soar_custom_lists_parser,
    soar_settings.add_soar_custom_list_get_parser,
    soar_settings.add_soar_email_templates_parser,
    soar_settings.add_soar_email_template_get_parser,
    soar_settings.add_soar_entities_blocklists_parser,
    soar_settings.add_soar_entities_blocklist_get_parser,
    soar_settings.add_soar_sla_definitions_parser,
    soar_settings.add_soar_sla_definition_get_parser,
    soar_settings.add_soar_request_templates_parser,
    soar_settings.add_soar_request_template_get_parser,
    soar_settings.add_soar_ingestion_connectors_parser,
    soar_settings.add_soar_ingestion_connector_get_parser,
    soar_settings.add_soar_webhooks_parser,
    soar_settings.add_soar_webhook_get_parser,
    soar_settings.add_case_config_parser,
    operations.add_runbook_parser,
    search.add_entity_parser,
    search.add_ioc_parser,
    data_tables.add_data_table_parser,
    detections.add_rule_parser,
    operations.add_monitoring_parser,
    operations.add_cost_parser,
    operations.add_ingestion_hygiene_parser,
    operations.add_cartography_parser,
    operations.add_mitre_parser,
    operations.add_cloud_status_parser,
    governance.add_proposals_parser,
    governance.add_fleet_parser,
]

# Command (and alias) -> handler.
COMMANDS = {
    "search": search.run_search_cli,
    "search-stats": search.run_search_stats_cli,
    "stats-search": search.run_search_stats_cli,
    "search-aggregate": search.run_search_aggregate_cli,
    "field-values": search.run_field_values_cli,
    "translate": search.run_translate_cli,
    "investigate": search.run_investigate_cli,
    "entity-search": search.run_entity_search_cli,
    "entity": search.run_entity_cli,
    "ioc": search.run_ioc_cli,
    "refine": search.run_refine_cli,
    "case": cases.run_case_cli,
    "alert": cases.run_alert_cli,
    "playbook": soar_automation.run_playbook_cli,
    "integration": soar_automation.run_integration_cli,
    "job": soar_automation.run_job_cli,
    "pack": detections.run_content_pack_cli,
    "curated": detections.run_curated_cli,
    "detect": detections.run_detect_cli,
    "marketplace": soar_automation.run_marketplace_cli,
    "dashboard": dashboards.run_dashboard_cli,
    "domain": tenant.run_domain_cli,
    "feed": ingestion.run_feed_cli,
    "pipeline": ingestion.run_pipeline_cli,
    "feed-schema": ingestion.run_feed_schema_cli,
    "parser": ingestion.run_parser_cli,
    "forwarder": ingestion.run_forwarder_cli,
    "import": ingestion.run_import_cli,
    "preview": tenant.run_preview_cli,
    "rbac": tenant.run_rbac_cli,
    "enrichment": tenant.run_enrichment_cli,
    "siem": tenant.run_siem_cli,
    "tina": cases.run_tina_cli,
    "logs": search.run_logs_cli,
    "soar-users": soar_settings.run_soar_users_cli,
    "soar-user-get": soar_settings.run_soar_user_get_cli,
    "soar-roles": soar_settings.run_soar_roles_cli,
    "soar-company-settings": soar_settings.run_soar_company_cli,
    "soar-data-retention": soar_settings.run_soar_retention_cli,
    "soar-environments": soar_settings.run_soar_environments_cli,
    "soar-environment-get": soar_settings.run_soar_environment_get_cli,
    "soar-environment-groups": soar_settings.run_soar_environment_groups_cli,
    "soar-remote-agents": soar_settings.run_soar_remote_agents_cli,
    "soar-remote-agent-get": soar_settings.run_soar_remote_agent_get_cli,
    "soar-email-settings": soar_settings.run_soar_email_settings_cli,
    "soar-support-settings": soar_settings.run_soar_support_settings_cli,
    "soar-networks": soar_settings.run_soar_networks_cli,
    "soar-network-get": soar_settings.run_soar_network_get_cli,
    "soar-domains": soar_settings.run_soar_domains_cli,
    "soar-domain-get": soar_settings.run_soar_domain_get_cli,
    "soar-custom-lists": soar_settings.run_soar_custom_lists_cli,
    "soar-custom-list-get": soar_settings.run_soar_custom_list_get_cli,
    "soar-email-templates": soar_settings.run_soar_email_templates_cli,
    "soar-email-template-get": soar_settings.run_soar_email_template_get_cli,
    "soar-entities-blocklists": soar_settings.run_soar_entities_blocklists_cli,
    "soar-entities-blocklist-get": soar_settings.run_soar_entities_blocklist_get_cli,
    "soar-sla-definitions": soar_settings.run_soar_sla_definitions_cli,
    "soar-sla-definition-get": soar_settings.run_soar_sla_definition_get_cli,
    "soar-request-templates": soar_settings.run_soar_request_templates_cli,
    "soar-request-template-get": soar_settings.run_soar_request_template_get_cli,
    "soar-ingestion-connectors": soar_settings.run_soar_ingestion_connectors_cli,
    "soar-ingestion-connector-get": soar_settings.run_soar_ingestion_connector_get_cli,
    "soar-webhooks": soar_settings.run_soar_webhooks_cli,
    "soar-webhook-get": soar_settings.run_soar_webhook_get_cli,
    "case-config": soar_settings.run_case_config_cli,
    "data-table": data_tables.run_data_table_cli,
    "detection": detections.run_detection_cli,
    "rule": detections.run_rule_cli,
    "runbook": operations.run_runbook_cli,
    "monitoring": operations.run_monitoring_cli,
    "cost": operations.run_cost_cli,
    "ingestion-hygiene": operations.run_ingestion_hygiene_cli,
    "cartography": operations.run_cartography_cli,
    "mitre": operations.run_mitre_cli,
    "cloud-status": operations.run_cloud_status_cli,
    "proposals": governance.run_proposals_cli,
    "fleet": governance.run_fleet_cli,
}


def main():
    parser = argparse.ArgumentParser(description="SecOps Workflow Engine CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)
    for add_parser in PARSERS:
        add_parser(subparsers)

    args = parser.parse_args()
    COMMANDS[args.command](args)


if __name__ == "__main__":
    main()
