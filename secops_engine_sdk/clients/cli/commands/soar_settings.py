"""CLI commands: SOAR platform settings and case configuration."""

import sys




from secops_engine_sdk.clients.cli._common import make_engine


def add_soar_users_parser(subparsers):
    # SOAR Users command
    soar_users_cmd = subparsers.add_parser("soar-users", help="Discover and filter SOAR users and external identity profiles")
    soar_users_cmd.add_argument("query", nargs="?", default="", help="Optional keyword filter matching user full name, email, or login identifier")
    soar_users_cmd.add_argument("--role", "-r", type=int, default=None, help="Filter by numeric SOC role ID")
    soar_users_cmd.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")


def add_soar_user_get_parser(subparsers):
    # SOAR User Get command
    soar_user_get_cmd = subparsers.add_parser("soar-user-get", help="Get deep inspection of a single SOAR user profile")
    soar_user_get_cmd.add_argument("user_id", help="SOAR user numeric ID or resource name")


def add_soar_roles_parser(subparsers):
    # SOAR SOC Roles command
    soar_roles_cmd = subparsers.add_parser("soar-roles", help="List configured SOC roles and workflow assignment access hierarchy")
    soar_roles_cmd.add_argument("--limit", type=int, default=100, help="Results limit (default: 100)")


def add_soar_company_settings_parser(subparsers):
    # SOAR Company Settings command
    soar_company_cmd = subparsers.add_parser("soar-company-settings", help="Get tenant company rebranding and reporting settings")


def add_soar_data_retention_parser(subparsers):
    # SOAR Data Retention Settings command
    soar_retention_cmd = subparsers.add_parser("soar-data-retention", help="Get SOAR data retention configuration and environment policy settings")


def add_soar_environments_parser(subparsers):
    # SOAR Environments command
    soar_envs_cmd = subparsers.add_parser("soar-environments", help="Search and list SOAR multi-tenancy environments")
    soar_envs_cmd.add_argument("query", nargs="?", default="", help="Optional keyword filter")
    soar_envs_cmd.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")


def add_soar_environment_get_parser(subparsers):
    # SOAR Environment Get command
    soar_env_get_cmd = subparsers.add_parser("soar-environment-get", help="Deep inspection of a single multi-tenancy environment")
    soar_env_get_cmd.add_argument("env_id", help="Numeric ID or resource name of the environment")


def add_soar_environment_groups_parser(subparsers):
    # SOAR Environment Groups command
    soar_env_groups_cmd = subparsers.add_parser("soar-environment-groups", help="Search and list environment group collections")
    soar_env_groups_cmd.add_argument("query", nargs="?", default="", help="Optional keyword filter")
    soar_env_groups_cmd.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")


def add_soar_remote_agents_parser(subparsers):
    # SOAR Remote Agents command
    soar_ra_cmd = subparsers.add_parser("soar-remote-agents", help="Search and list remote SOAR execution agents and bindings")
    soar_ra_cmd.add_argument("query", nargs="?", default="", help="Optional keyword filter matching display name or identifier")
    soar_ra_cmd.add_argument("--env", "-e", default="", help="Filter by bound environment name")
    soar_ra_cmd.add_argument("--state", "-s", default="", help="Filter by agent state (e.g. ACTIVE, INACTIVE)")
    soar_ra_cmd.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")


def add_soar_remote_agent_get_parser(subparsers):
    # SOAR Remote Agent Get command
    soar_ra_get_cmd = subparsers.add_parser("soar-remote-agent-get", help="Deep inspection of a single remote agent including certificates")
    soar_ra_get_cmd.add_argument("agent_id", help="Numeric ID or resource name of the remote agent")


def add_soar_email_settings_parser(subparsers):
    # SOAR Email Settings command
    soar_email_cmd = subparsers.add_parser("soar-email-settings", help="Get composite SOAR email transport and SMTP configuration")


def add_soar_support_settings_parser(subparsers):
    # SOAR Google Support Access Settings command
    soar_support_cmd = subparsers.add_parser("soar-support-settings", help="Get Google Support access delegation parameters")


def add_soar_networks_parser(subparsers):
    # SOAR Networks commands
    soar_net_cmd = subparsers.add_parser("soar-networks", help="Search and list customer CIDR network address ranges")
    soar_net_cmd.add_argument("query", nargs="?", default="", help="Optional keyword filter matching display name or IP range")
    soar_net_cmd.add_argument("--env", "-e", default="", help="Filter by environment name")
    soar_net_cmd.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")


def add_soar_network_get_parser(subparsers):
    soar_net_get_cmd = subparsers.add_parser("soar-network-get", help="Deep inspection of a single customer CIDR network")
    soar_net_get_cmd.add_argument("network_id", help="Numeric ID or resource name of the network")


def add_soar_domains_parser(subparsers):
    # SOAR Domains commands
    soar_dom_cmd = subparsers.add_parser("soar-domains", help="Search and list approved customer domain names")
    soar_dom_cmd.add_argument("query", nargs="?", default="", help="Optional keyword filter matching domain name")
    soar_dom_cmd.add_argument("--env", "-e", default="", help="Filter by environment name")
    soar_dom_cmd.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")


def add_soar_domain_get_parser(subparsers):
    soar_dom_get_cmd = subparsers.add_parser("soar-domain-get", help="Deep inspection of a single approved customer domain")
    soar_dom_get_cmd.add_argument("domain_id", help="Numeric ID or resource name of the domain")


def add_soar_custom_lists_parser(subparsers):
    # SOAR Custom Lists commands
    soar_cl_cmd = subparsers.add_parser("soar-custom-lists", help="Search and list SOAR custom key-value style retention lists")
    soar_cl_cmd.add_argument("query", nargs="?", default="", help="Optional keyword filter matching list name or description")
    soar_cl_cmd.add_argument("--category", "-c", default="", help="Filter by category (e.g., 'malicious_domains', 'High Value')")
    soar_cl_cmd.add_argument("--env", "-e", default="", help="Filter by environment name")
    soar_cl_cmd.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")


def add_soar_custom_list_get_parser(subparsers):
    soar_cl_get_cmd = subparsers.add_parser("soar-custom-list-get", help="Deep inspection of a single SOAR custom list record")
    soar_cl_get_cmd.add_argument("list_id", help="Numeric ID or resource name of the custom list")


def add_soar_email_templates_parser(subparsers):
    # SOAR Email Templates commands
    soar_et_cmd = subparsers.add_parser("soar-email-templates", help="Search and list plain text and HTML email templates")
    soar_et_cmd.add_argument("query", nargs="?", default="", help="Optional keyword filter matching template name or description")
    soar_et_cmd.add_argument("--type", "-t", default="", help="Filter by template type (e.g. TEMPLATE, HTML_FORMAT)")
    soar_et_cmd.add_argument("--env", "-e", default="", help="Filter by environment name")
    soar_et_cmd.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")


def add_soar_email_template_get_parser(subparsers):
    soar_et_get_cmd = subparsers.add_parser("soar-email-template-get", help="Deep inspection of a single email template including body content")
    soar_et_get_cmd.add_argument("template_id", help="Numeric ID or resource name of the email template")


def add_soar_entities_blocklists_parser(subparsers):
    # SOAR Entities Blocklist commands
    soar_eb_cmd = subparsers.add_parser("soar-entities-blocklists", help="Search and list entity extraction noise-reduction blocklists")
    soar_eb_cmd.add_argument("query", nargs="?", default="", help="Optional keyword filter matching entity value")
    soar_eb_cmd.add_argument("--entity-type", "-t", default="", help="Filter by entity type (e.g. FILENAME, USERUNIQNAME)")
    soar_eb_cmd.add_argument("--env", "-e", default="", help="Filter by environment name")
    soar_eb_cmd.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")


def add_soar_entities_blocklist_get_parser(subparsers):
    soar_eb_get_cmd = subparsers.add_parser("soar-entities-blocklist-get", help="Deep inspection of a single entity blocklist entry")
    soar_eb_get_cmd.add_argument("blocklist_id", help="Numeric ID or resource name of the blocklist entry")


def add_soar_sla_definitions_parser(subparsers):
    # SOAR SLA Definitions commands
    soar_sla_cmd = subparsers.add_parser("soar-sla-definitions", help="Search and list Service Level Agreement definitions")
    soar_sla_cmd.add_argument("query", nargs="?", default="", help="Optional keyword filter matching SLA name or type value")
    soar_sla_cmd.add_argument("--sla-type", "-t", default="", help="Filter by SLA type (CASE_STAGE, CASE_PRIORITY)")
    soar_sla_cmd.add_argument("--env", "-e", default="", help="Filter by environment name")
    soar_sla_cmd.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")


def add_soar_sla_definition_get_parser(subparsers):
    soar_sla_get_cmd = subparsers.add_parser("soar-sla-definition-get", help="Deep inspection of a single SLA definition")
    soar_sla_get_cmd.add_argument("sla_id", help="Numeric ID or resource name of the SLA definition")


def add_soar_request_templates_parser(subparsers):
    # SOAR Request Templates commands
    soar_rt_cmd = subparsers.add_parser("soar-request-templates", help="Search and list manual case request form templates")
    soar_rt_cmd.add_argument("query", nargs="?", default="", help="Optional keyword filter matching template name or description")
    soar_rt_cmd.add_argument("--env", "-e", default="", help="Filter by environment name")
    soar_rt_cmd.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")


def add_soar_request_template_get_parser(subparsers):
    soar_rt_get_cmd = subparsers.add_parser("soar-request-template-get", help="Deep inspection of a single request template and form field definitions")
    soar_rt_get_cmd.add_argument("template_id", help="Numeric ID or resource name of the request template")


def add_soar_ingestion_connectors_parser(subparsers):
    # SOAR Ingestion Connectors commands
    soar_ic_cmd = subparsers.add_parser("soar-ingestion-connectors", help="Search and list configured SOAR ingestion connector instances")
    soar_ic_cmd.add_argument("query", nargs="?", default="", help="Optional keyword filter matching connector name, identifier, or integration")
    soar_ic_cmd.add_argument("--integration", "-i", default="-", help="Filter by integration name (default: '-')")
    soar_ic_cmd.add_argument("--connector-id", "-c", default="-", help="Filter by connector ID (default: '-')")
    soar_ic_cmd.add_argument("--env", "-e", default="", help="Filter by environment name")
    soar_ic_cmd.add_argument("--enabled", action="store_true", help="Filter only enabled connector instances")
    soar_ic_cmd.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")


def add_soar_ingestion_connector_get_parser(subparsers):
    soar_ic_get_cmd = subparsers.add_parser("soar-ingestion-connector-get", help="Deep inspection of a single SOAR ingestion connector instance")
    soar_ic_get_cmd.add_argument("instance_id", help="Numeric ID or resource name of the connector instance")
    soar_ic_get_cmd.add_argument("--integration", "-i", default="-", help="Integration name (default: '-')")
    soar_ic_get_cmd.add_argument("--connector-id", "-c", default="-", help="Connector ID (default: '-')")


def add_soar_webhooks_parser(subparsers):
    # SOAR Ingestion Webhooks commands
    soar_wh_cmd = subparsers.add_parser("soar-webhooks", help="Search and list configured SOAR event ingestion webhooks")
    soar_wh_cmd.add_argument("query", nargs="?", default="", help="Optional keyword filter matching webhook display name or description")
    soar_wh_cmd.add_argument("--env", "-e", default="", help="Filter by environment name")
    soar_wh_cmd.add_argument("--enabled", action="store_true", help="Filter only enabled webhooks")
    soar_wh_cmd.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")


def add_soar_webhook_get_parser(subparsers):
    soar_wh_get_cmd = subparsers.add_parser("soar-webhook-get", help="Deep inspection of a single SOAR event ingestion webhook and JSON schema mapping")
    soar_wh_get_cmd.add_argument("webhook_id", help="UUID identifier or resource name of the webhook")


def add_case_config_parser(subparsers):
    # Case Data Configuration command
    case_config_cmd = subparsers.add_parser("case-config", help="Explore case configuration data: views, custom fields, calculated fields, alert grouping, tags, stages, close reasons, dynamic parameters, title rules")
    case_config_sub = case_config_cmd.add_subparsers(dest="config_action", required=True)

    cc_tags = case_config_sub.add_parser("tags", help="List and search case tag classification rules")
    cc_tags.add_argument("query", nargs="?", default="", help="Optional keyword filter")
    cc_tags.add_argument("--criteria", "-c", default="ALL", help="Filter by match criteria (DATA_DRIVEN, BY_VENDOR, BY_PRODUCT, etc.)")
    cc_tags.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")

    cc_stages = case_config_sub.add_parser("stages", help="List ordered SOC case lifecycle pipeline stages")
    cc_stages.add_argument("--limit", type=int, default=100, help="Results limit (default: 100)")

    cc_close = case_config_sub.add_parser("close-reasons", help="List predefined case close reasons and root causes")
    cc_close.add_argument("--limit", type=int, default=100, help="Results limit (default: 100)")

    cc_params = case_config_sub.add_parser("close-params", help="List dynamic form parameters and custom field schemas for case closure")
    cc_params.add_argument("--limit", type=int, default=100, help="Results limit (default: 100)")

    cc_title = case_config_sub.add_parser("title-rules", help="Get case title formatting priority rules")

    cc_views = case_config_sub.add_parser("views", help="Search and list Case, Alert, and Detection layout views")
    cc_views.add_argument("query", nargs="?", default="", help="Optional keyword filter")
    cc_views.add_argument("--type", "-t", default="", help="Filter by view type (e.g., CASE_OVERVIEW_V2, ALERT_OVERVIEW_V2, DETECTION_OVERVIEW)")
    cc_views.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")

    cc_view_get = case_config_sub.add_parser("view-get", help="Deep inspection of a specific layout view template")
    cc_view_get.add_argument("view_id", help="Numeric ID or UUID identifier of the view template")

    cc_cfields = case_config_sub.add_parser("custom-fields", help="Search and list custom typed fields across Case and Alert scopes")
    cc_cfields.add_argument("query", nargs="?", default="", help="Optional keyword filter")
    cc_cfields.add_argument("--type", "-t", default="", help="Filter by field type (e.g., LIST, MULTIPLE_CHOICE_LIST, DATE_TIME, FREE_TEXT)")
    cc_cfields.add_argument("--scope", "-s", default="", help="Filter by scope (e.g., Case, Alert)")
    cc_cfields.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")

    cc_cfield_get = case_config_sub.add_parser("custom-field-get", help="Deep inspection of a single custom field definition")
    cc_cfield_get.add_argument("field_id", help="Numeric ID or resource name of the custom field")

    cc_calc = case_config_sub.add_parser("calculated-fields", help="Search and list calculated field formula definitions")
    cc_calc.add_argument("query", nargs="?", default="", help="Optional keyword filter")
    cc_calc.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")

    cc_calc_get = case_config_sub.add_parser("calculated-field-get", help="Deep inspection of a single calculated field definition")
    cc_calc_get.add_argument("definition_id", help="Numeric ID or resource name of the calculated field definition")

    cc_ag_rules = case_config_sub.add_parser("alert-grouping-rules", help="Search and list alert grouping rules determining case clustering")
    cc_ag_rules.add_argument("query", nargs="?", default="", help="Optional keyword filter")
    cc_ag_rules.add_argument("--category", "-c", default="", help="Filter by category (e.g., ALL, ALERT_TYPE, PRODUCT_NAME)")
    cc_ag_rules.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")

    cc_ag_rule_get = case_config_sub.add_parser("alert-grouping-rule-get", help="Deep inspection of a single alert grouping rule")
    cc_ag_rule_get.add_argument("rule_id", help="Numeric ID or resource name of the alert grouping rule")

    cc_ag_settings = case_config_sub.add_parser("alert-grouping-settings", help="Get global SOAR alert grouping configuration parameters")


def run_soar_users_cli(args):
    engine = make_engine()
    query = args.query
    role = args.role
    limit = args.limit
    role_str = f"role={role}" if role is not None else "all roles"
    print(f"\n[CLI] Searching SOAR Users (query='{query}', {role_str})...")
    try:
        batch = engine.search_soar_users(query=query, role_filter=role, limit=limit)
        print(f"\n=== SOAR USERS (Showing {len(batch.users)} of {batch.total_count}) ===")
        if not batch.users:
            print("  No users matched search criteria.")
        else:
            print(f"  {'USER ID':10s} {'FULL NAME':26s} {'EMAIL':32s} {'ROLES':15s} {'STATE'}")
            print("  " + "-" * 95)
            for u in batch.users:
                roles_str = str(u.soc_roles) if u.soc_roles else "[]"
                print(f"  {u.id:10s} {u.user_full_name:26s} {u.email:32s} {roles_str:15s} {u.account_state}")
        print()
    except Exception as e:
        print(f"Error listing SOAR users: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_user_get_cli(args):
    engine = make_engine()
    target = args.user_id
    print(f"\n[CLI] Retrieving SOAR User Profile: '{target}'...")
    try:
        detail = engine.get_soar_user(target)
        u = detail.summary
        print(f"\n=== SOAR USER: {u.user_full_name} ===")
        print(f"  ID                  : {u.id}")
        print(f"  Name                : {u.name}")
        print(f"  Full Name           : {u.user_full_name}")
        print(f"  First / Last Name   : {u.first_name} {u.last_name}")
        print(f"  Email               : {u.email}")
        print(f"  Login Identifier    : {u.login_identifier}")
        print(f"  Provider Name       : {u.provider_name}")
        print(f"  User Type           : {u.user_type}")
        print(f"  Account State       : {u.account_state}")
        print(f"  SOC Roles           : {u.soc_roles}")
        perm_names = [p.get("name", "") for p in u.permission_groups if isinstance(p, dict)]
        print(f"  Permission Groups   : {', '.join(perm_names) if perm_names else 'None'}")
        print(f"  All Envs Access     : {'YES' if u.has_all_environments_access else 'NO'}")
        print(f"  Environments JSON   : {detail.environments_json or '[]'}")
        print(f"  Allowed Platforms   : {', '.join(detail.allowed_platforms) if detail.allowed_platforms else 'None'}")
        print()
    except Exception as e:
        print(f"Error fetching SOAR user: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_roles_cli(args):
    engine = make_engine()
    limit = args.limit
    print(f"\n[CLI] Listing SOAR SOC Roles...")
    try:
        batch = engine.list_soc_roles(limit=limit)
        print(f"\n=== SOAR SOC ROLES ({len(batch.roles)}) ===")
        if not batch.roles:
            print("  No SOC roles configured.")
        else:
            print(f"  {'ROLE ID':10s} {'DISPLAY NAME':28s} {'ADDITIONAL ROLES ACCESS'}")
            print("  " + "-" * 75)
            for r in batch.roles:
                add_str = ", ".join(r.additional_roles_access) if r.additional_roles_access else "None"
                print(f"  {r.id:10s} {r.display_name:28s} {add_str}")
        print()
    except Exception as e:
        print(f"Error listing SOC roles: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_company_cli(args):
    engine = make_engine()
    print(f"\n[CLI] Retrieving SOAR Company Rebranding & Reporting Settings...")
    try:
        batch = engine.get_company_settings()
        print(f"\n=== SOAR COMPANY SETTINGS ({len(batch.properties)} properties) ===")
        if not batch.properties:
            print("  No company settings returned.")
        else:
            print(f"  {'PROPERTY KEY':35s} {'DISPLAY NAME':35s} {'VALUE'}")
            print("  " + "-" * 95)
            for p in batch.properties:
                print(f"  {p.property_key:35s} {p.display_name:35s} {p.value}")
        print()
    except Exception as e:
        print(f"Error retrieving company settings: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_retention_cli(args):
    engine = make_engine()
    print(f"\n[CLI] Retrieving SOAR Data Retention & Environment Policy Settings...")
    try:
        batch = engine.get_data_retention_settings()
        print(f"\n=== SOAR DATA RETENTION SETTINGS ({len(batch.properties)} properties) ===")
        if not batch.properties:
            print("  No data retention settings returned.")
        else:
            print(f"  {'PROPERTY KEY':38s} {'DISPLAY NAME':35s} {'VALUE'}")
            print("  " + "-" * 95)
            for p in batch.properties:
                print(f"  {p.property_key:38s} {p.display_name:35s} {p.value}")
        print()
    except Exception as e:
        print(f"Error retrieving data retention settings: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_environments_cli(args):
    engine = make_engine()
    query = args.query
    limit = args.limit
    print(f"\n[CLI] Searching Multi-Tenancy Environments (query='{query}', limit={limit})...")
    try:
        batch = engine.search_environments(query=query, limit=limit)
        print(f"\n=== SOAR ENVIRONMENTS (Showing {len(batch.environments)} of {batch.total_count}) ===")
        if not batch.environments:
            print("  No environments matched criteria.")
        else:
            print(f"  {'ID / RESOURCE NAME':30s} {'DISPLAY NAME':25s} {'SYSTEM':8s} {'RETENTION':12s} {'ALIASES'}")
            print("  " + "-" * 105)
            for env in batch.environments:
                sys_str = "YES" if env.system else "NO"
                ret_str = f"{env.retention_duration} days" if env.retention_duration else "DEFAULT"
                aliases_str = ", ".join(env.aliases) if env.aliases else "None"
                print(f"  {env.id:30s} {env.display_name:25s} {sys_str:8s} {ret_str:12s} {aliases_str}")
        print()
    except Exception as e:
        print(f"Error searching environments: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_environment_get_cli(args):
    engine = make_engine()
    env_id = args.env_id
    print(f"\n[CLI] Retrieving Environment: '{env_id}'...")
    try:
        detail = engine.get_environment(env_id)
        env = detail.summary
        print(f"\n=== SOAR ENVIRONMENT: {env.display_name} ({env.id}) ===")
        print(f"  ID                  : {env.id}")
        print(f"  Resource Name       : {env.name}")
        print(f"  Display Name        : {env.display_name}")
        print(f"  System Environment  : {'YES' if env.system else 'NO'}")
        print(f"  Retention Duration  : {env.retention_duration} days")
        print(f"  Weight              : {env.weight}")
        if env.aliases:
            print(f"  Aliases ({len(env.aliases)}):")
            for a in env.aliases:
                print(f"    - {a}")
        else:
            print("  Aliases             : None")
        if env.data_access_scopes:
            print(f"  Data Access Scopes ({len(env.data_access_scopes)}):")
            for s in env.data_access_scopes:
                print(f"    - {s}")
        else:
            print("  Data Access Scopes  : None")
        print()
    except Exception as e:
        print(f"Error retrieving environment: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_environment_groups_cli(args):
    engine = make_engine()
    query = args.query
    limit = args.limit
    print(f"\n[CLI] Searching Environment Groups (query='{query}', limit={limit})...")
    try:
        batch = engine.search_environment_groups(query=query, limit=limit)
        print(f"\n=== SOAR ENVIRONMENT GROUPS (Showing {len(batch.groups)} of {batch.total_count}) ===")
        if not batch.groups:
            print("  No environment groups matched criteria.")
        else:
            print(f"  {'GROUP ID':30s} {'DISPLAY NAME':30s} {'BOUND ENVIRONMENTS'}")
            print("  " + "-" * 95)
            for g in batch.groups:
                envs_str = ", ".join(g.environments) if g.environments else "None"
                print(f"  {g.id:30s} {g.display_name:30s} {envs_str}")
        print()
    except Exception as e:
        print(f"Error searching environment groups: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_remote_agents_cli(args):
    engine = make_engine()
    query = args.query
    environment = args.env
    agent_state = args.state
    limit = args.limit
    print(f"\n[CLI] Searching Remote SOAR Agents (query='{query}', env='{environment}', state='{agent_state}', limit={limit})...")
    try:
        batch = engine.search_remote_agents(
            query=query,
            environment=environment,
            agent_state=agent_state,
            limit=limit,
        )
        print(f"\n=== REMOTE SOAR AGENTS (Showing {len(batch.remote_agents)} of {batch.total_count}) ===")
        if not batch.remote_agents:
            print("  No remote agents matched criteria.")
        else:
            print(f"  {'ID':20s} {'DISPLAY NAME':22s} {'STATE':10s} {'LOGGING':10s} {'IDENTIFIER':38s} {'ENVIRONMENTS'}")
            print("  " + "-" * 125)
            for a in batch.remote_agents:
                envs_str = ", ".join(a.environments) if a.environments else "None"
                print(f"  {a.id:20s} {a.display_name:22s} {a.agent_state:10s} {a.logging_level:10s} {a.identifier:38s} {envs_str}")
        print()
    except Exception as e:
        print(f"Error searching remote agents: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_remote_agent_get_cli(args):
    engine = make_engine()
    agent_id = args.agent_id
    print(f"\n[CLI] Retrieving Remote Agent: '{agent_id}'...")
    try:
        detail = engine.get_remote_agent(agent_id)
        a = detail.summary
        print(f"\n=== REMOTE SOAR AGENT: {a.display_name} ({a.id}) ===")
        print(f"  ID                  : {a.id}")
        print(f"  Resource Name       : {a.name}")
        print(f"  Display Name        : {a.display_name}")
        print(f"  Identifier / UUID   : {a.identifier}")
        print(f"  Agent State         : {a.agent_state}")
        print(f"  Logging Level       : {a.logging_level}")
        print(f"  Installer Link      : {a.installer_link or 'N/A'}")
        if a.environments:
            print(f"  Bound Environments ({len(a.environments)}):")
            for env in a.environments:
                print(f"    - {env}")
        else:
            print("  Bound Environments  : None")
        if detail.certificate:
            cert_lines = detail.certificate.strip().splitlines()
            print(f"  Certificate         : Present ({len(cert_lines)} lines, starts: {cert_lines[0] if cert_lines else ''})")
        else:
            print("  Certificate         : None")
        print()
    except Exception as e:
        print(f"Error retrieving remote agent: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_email_settings_cli(args):
    engine = make_engine()
    print(f"\n[CLI] Retrieving SOAR Email Transport Configuration...")
    try:
        batch = engine.get_email_settings()
        mode_str = "Custom SMTP Server" if batch.use_custom else "Google Default SMTP Server"
        print(f"\n=== SOAR EMAIL SETTINGS (Transport: {mode_str}) ===")
        print(f"  Use Custom SMTP     : {'YES' if batch.use_custom else 'NO'}")
        print(f"\n  {'PROPERTY KEY':30s} {'DISPLAY NAME':30s} {'VALUE'}")
        print("  " + "-" * 85)
        for p in batch.properties:
            # Mask passwords for CLI display
            val = "********" if "password" in p.property_key.lower() and p.value else p.value
            print(f"  {p.property_key:30s} {p.display_name:30s} {val}")
        print()
    except Exception as e:
        print(f"Error retrieving email settings: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_support_settings_cli(args):
    engine = make_engine()
    print(f"\n[CLI] Retrieving Google Support Access Delegation Parameters...")
    try:
        batch = engine.get_support_settings()
        print(f"\n=== GOOGLE SUPPORT ACCESS SETTINGS ({len(batch.properties)} properties) ===")
        if not batch.properties:
            print("  No support access settings returned.")
        else:
            print(f"  {'PROPERTY KEY':25s} {'DISPLAY NAME':30s} {'VALUE'}")
            print("  " + "-" * 85)
            for p in batch.properties:
                print(f"  {p.property_key:25s} {p.display_name:30s} {p.value}")
        print()
    except Exception as e:
        print(f"Error retrieving support settings: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_networks_cli(args):
    engine = make_engine()
    query = args.query
    environment = args.env
    limit = args.limit
    print(f"\n[CLI] Searching SOAR Networks (query='{query}', env='{environment}', limit={limit})...")
    try:
        batch = engine.search_soar_networks(query=query, environment=environment, limit=limit)
        print(f"\n=== SOAR NETWORKS (Showing {len(batch.networks)} of {batch.total_count}) ===")
        if not batch.networks:
            print("  No SOAR networks matched criteria.")
        else:
            print(f"  {'ID':6s} {'DISPLAY NAME':28s} {'IP RANGE / CIDR':22s} {'PRIORITY':10s} {'BOUND ENVIRONMENTS'}")
            print("  " + "-" * 95)
            for n in batch.networks:
                envs_str = ", ".join(n.environments) if n.environments else "All / Global"
                print(f"  {n.id:6s} {n.display_name:28s} {n.address:22s} {str(n.priority):10s} {envs_str}")
        print()
    except Exception as e:
        print(f"Error searching SOAR networks: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_network_get_cli(args):
    engine = make_engine()
    network_id = args.network_id
    print(f"\n[CLI] Retrieving SOAR Network: '{network_id}'...")
    try:
        detail = engine.get_soar_network(network_id)
        n = detail.summary
        print(f"\n=== SOAR NETWORK: {n.display_name} ({n.id}) ===")
        print(f"  ID                  : {n.id}")
        print(f"  Resource Name       : {n.name}")
        print(f"  Display Name        : {n.display_name}")
        print(f"  IP Range / CIDR     : {n.address}")
        print(f"  Priority            : {n.priority}")
        if n.environments:
            print(f"  Bound Environments ({len(n.environments)}):")
            for env in n.environments:
                print(f"    - {env}")
        else:
            print("  Bound Environments  : All / Global")
        print()
    except Exception as e:
        print(f"Error retrieving SOAR network: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_domains_cli(args):
    engine = make_engine()
    query = args.query
    environment = args.env
    limit = args.limit
    print(f"\n[CLI] Searching SOAR Approved Domains (query='{query}', env='{environment}', limit={limit})...")
    try:
        batch = engine.search_soar_domains(query=query, environment=environment, limit=limit)
        print(f"\n=== SOAR APPROVED DOMAINS (Showing {len(batch.domains)} of {batch.total_count}) ===")
        if not batch.domains:
            print("  No SOAR domains matched criteria.")
        else:
            print(f"  {'ID':6s} {'DOMAIN NAME':36s} {'BOUND ENVIRONMENTS'}")
            print("  " + "-" * 75)
            for d in batch.domains:
                envs_str = ", ".join(d.environments) if d.environments else "All / Global"
                print(f"  {d.id:6s} {d.display_name:36s} {envs_str}")
        print()
    except Exception as e:
        print(f"Error searching SOAR domains: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_domain_get_cli(args):
    engine = make_engine()
    domain_id = args.domain_id
    print(f"\n[CLI] Retrieving SOAR Approved Domain: '{domain_id}'...")
    try:
        detail = engine.get_soar_domain(domain_id)
        d = detail.summary
        print(f"\n=== SOAR DOMAIN: {d.display_name} ({d.id}) ===")
        print(f"  ID                  : {d.id}")
        print(f"  Resource Name       : {d.name}")
        print(f"  Domain Name         : {d.display_name}")
        if d.environments:
            print(f"  Bound Environments ({len(d.environments)}):")
            for env in d.environments:
                print(f"    - {env}")
        else:
            print("  Bound Environments  : All / Global")
        print()
    except Exception as e:
        print(f"Error retrieving SOAR domain: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_custom_lists_cli(args):
    engine = make_engine()
    query = args.query
    category = args.category
    environment = args.env
    limit = args.limit
    print(f"\n[CLI] Searching SOAR Custom Lists (query='{query}', category='{category}', env='{environment}', limit={limit})...")
    try:
        batch = engine.search_soar_custom_lists(query=query, category=category, environment=environment, limit=limit)
        print(f"\n=== SOAR CUSTOM LISTS (Showing {len(batch.custom_lists)} of {batch.total_count}) ===")
        if not batch.custom_lists:
            print("  No custom lists matched criteria.")
        else:
            print(f"  {'ID':6s} {'NAME / IDENTIFIER':32s} {'CATEGORY':22s} {'BOUND ENVIRONMENTS'}")
            print("  " + "-" * 95)
            for cl in batch.custom_lists:
                envs_str = ", ".join(cl.environments) if cl.environments else "All / Global"
                print(f"  {cl.id:6s} {cl.entity_identifier:32s} {cl.category:22s} {envs_str}")
        print()
    except Exception as e:
        print(f"Error searching SOAR custom lists: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_custom_list_get_cli(args):
    engine = make_engine()
    list_id = args.list_id
    print(f"\n[CLI] Retrieving SOAR Custom List: '{list_id}'...")
    try:
        detail = engine.get_soar_custom_list(list_id)
        cl = detail.summary
        print(f"\n=== SOAR CUSTOM LIST: {cl.entity_identifier} ({cl.id}) ===")
        print(f"  ID                  : {cl.id}")
        print(f"  Resource Name       : {cl.name}")
        print(f"  Entity Identifier   : {cl.entity_identifier}")
        print(f"  Category            : {cl.category}")
        if cl.environments:
            print(f"  Bound Environments ({len(cl.environments)}):")
            for env in cl.environments:
                print(f"    - {env}")
        else:
            print("  Bound Environments  : All / Global")
        print()
    except Exception as e:
        print(f"Error retrieving SOAR custom list: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_email_templates_cli(args):
    engine = make_engine()
    query = args.query
    template_type = args.type
    environment = args.env
    limit = args.limit
    print(f"\n[CLI] Searching Email Templates (query='{query}', type='{template_type}', env='{environment}', limit={limit})...")
    try:
        batch = engine.search_email_templates(query=query, template_type=template_type, environment=environment, limit=limit)
        print(f"\n=== SOAR EMAIL TEMPLATES (Showing {len(batch.email_templates)} of {batch.total_count}) ===")
        if not batch.email_templates:
            print("  No email templates matched criteria.")
        else:
            print(f"  {'ID':6s} {'NAME':36s} {'TYPE':14s} {'AUTHOR':20s} {'BOUND ENVIRONMENTS'}")
            print("  " + "-" * 105)
            for t in batch.email_templates:
                envs_str = ", ".join(t.environments) if t.environments else "All / Global"
                print(f"  {t.id:6s} {t.display_name:36s} {t.template_type:14s} {t.author:20s} {envs_str}")
        print()
    except Exception as e:
        print(f"Error searching email templates: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_email_template_get_cli(args):
    engine = make_engine()
    template_id = args.template_id
    print(f"\n[CLI] Retrieving Email Template: '{template_id}'...")
    try:
        detail = engine.get_email_template(template_id)
        t = detail.summary
        print(f"\n=== EMAIL TEMPLATE: {t.display_name} ({t.id}) ===")
        print(f"  ID                  : {t.id}")
        print(f"  Resource Name       : {t.name}")
        print(f"  Display Name        : {t.display_name}")
        print(f"  Template Type       : {t.template_type}")
        print(f"  Author              : {t.author}")
        if t.environments:
            print(f"  Bound Environments ({len(t.environments)}):")
            for env in t.environments:
                print(f"    - {env}")
        else:
            print("  Bound Environments  : All / Global")
        if detail.content:
            print(f"\n--- Content Body ({len(detail.content)} bytes) ---")
            lines = detail.content.strip().splitlines()
            for line in lines[:15]:
                print(f"  {line}")
            if len(lines) > 15:
                print(f"  ... ({len(lines) - 15} more lines)")
        print()
    except Exception as e:
        print(f"Error retrieving email template: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_entities_blocklists_cli(args):
    engine = make_engine()
    query = args.query
    entity_type = args.entity_type
    environment = args.env
    limit = args.limit
    print(f"\n[CLI] Searching Entities Blocklists (query='{query}', entity_type='{entity_type}', env='{environment}', limit={limit})...")
    try:
        batch = engine.search_entities_blocklists(query=query, entity_type=entity_type, environment=environment, limit=limit)
        print(f"\n=== SOAR ENTITIES BLOCKLIST (Showing {len(batch.blocklist_entries)} of {batch.total_count}) ===")
        if not batch.blocklist_entries:
            print("  No entity blocklist entries matched criteria.")
        else:
            print(f"  {'ID':6s} {'ENTITY TYPE':18s} {'VALUE':36s} {'ACTION':22s} {'BOUND ENVIRONMENTS'}")
            print("  " + "-" * 105)
            for eb in batch.blocklist_entries:
                envs_str = ", ".join(eb.environments) if eb.environments else "All / Global"
                print(f"  {eb.id:6s} {eb.entity_type:18s} {eb.entity_identifier:36s} {eb.action:22s} {envs_str}")
        print()
    except Exception as e:
        print(f"Error searching entities blocklists: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_entities_blocklist_get_cli(args):
    engine = make_engine()
    blocklist_id = args.blocklist_id
    print(f"\n[CLI] Retrieving Entities Blocklist Entry: '{blocklist_id}'...")
    try:
        detail = engine.get_entities_blocklist(blocklist_id)
        eb = detail.summary
        print(f"\n=== ENTITY BLOCKLIST ENTRY: {eb.entity_identifier} ({eb.id}) ===")
        print(f"  ID                  : {eb.id}")
        print(f"  Resource Name       : {eb.name}")
        print(f"  Entity Type         : {eb.entity_type}")
        print(f"  Entity Identifier   : {eb.entity_identifier}")
        print(f"  Action              : {eb.action}")
        if eb.environments:
            print(f"  Bound Environments ({len(eb.environments)}):")
            for env in eb.environments:
                print(f"    - {env}")
        else:
            print("  Bound Environments  : All / Global")
        print()
    except Exception as e:
        print(f"Error retrieving entities blocklist entry: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_sla_definitions_cli(args):
    engine = make_engine()
    query = args.query
    sla_type = args.sla_type
    environment = args.env
    limit = args.limit
    print(f"\n[CLI] Searching SLA Definitions (query='{query}', sla_type='{sla_type}', env='{environment}', limit={limit})...")
    try:
        batch = engine.search_sla_definitions(query=query, sla_type=sla_type, environment=environment, limit=limit)
        print(f"\n=== SOAR SLA DEFINITIONS (Showing {len(batch.sla_definitions)} of {batch.total_count}) ===")
        if not batch.sla_definitions:
            print("  No SLA definitions matched criteria.")
        else:
            print(f"  {'ID':6s} {'NAME':28s} {'SLA TYPE':16s} {'TYPE VALUES':20s} {'PERIOD':14s} {'BOUND ENVIRONMENTS'}")
            print("  " + "-" * 105)
            for s in batch.sla_definitions:
                period_str = f"{s.sla_period} {s.sla_period_time_unit}" if s.sla_period else "N/A"
                envs_str = ", ".join(s.environments) if s.environments else "All / Global"
                types_str = ", ".join(s.sla_type_values) if s.sla_type_values else "N/A"
                print(f"  {s.id:6s} {s.name:28s} {s.sla_type:16s} {types_str:20s} {period_str:14s} {envs_str}")
        print()
    except Exception as e:
        print(f"Error searching SLA definitions: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_sla_definition_get_cli(args):
    engine = make_engine()
    sla_id = args.sla_id
    print(f"\n[CLI] Retrieving SLA Definition: '{sla_id}'...")
    try:
        detail = engine.get_sla_definition(sla_id)
        s = detail.summary
        print(f"\n=== SLA DEFINITION: {s.name} ({s.id}) ===")
        print(f"  ID                  : {s.id}")
        print(f"  Resource Name       : {s.name}")
        print(f"  SLA Type            : {s.sla_type}")
        types_str = ", ".join(s.sla_type_values) if s.sla_type_values else "N/A"
        print(f"  SLA Type Values     : {types_str}")
        print(f"  Standard Period     : {s.sla_period} {s.sla_period_time_unit}")
        if s.critical_sla_period:
            print(f"  Critical Period     : {s.critical_sla_period} {s.critical_sla_period_time_unit}")
        if s.environments:
            print(f"  Bound Environments ({len(s.environments)}):")
            for env in s.environments:
                print(f"    - {env}")
        else:
            print("  Bound Environments  : All / Global")
        print()
    except Exception as e:
        print(f"Error retrieving SLA definition: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_request_templates_cli(args):
    engine = make_engine()
    query = args.query
    environment = args.env
    limit = args.limit
    print(f"\n[CLI] Searching Request Templates (query='{query}', env='{environment}', limit={limit})...")
    try:
        batch = engine.search_request_templates(query=query, environment=environment, limit=limit)
        print(f"\n=== SOAR REQUEST TEMPLATES (Showing {len(batch.request_templates)} of {batch.total_count}) ===")
        if not batch.request_templates:
            print("  No request templates matched criteria.")
        else:
            print(f"  {'ID':6s} {'NAME':30s} {'FIELDS':8s} {'BOUND ENVIRONMENTS':20s} {'VISUAL FAMILY'}")
            print("  " + "-" * 95)
            for rt in batch.request_templates:
                envs_str = ", ".join(rt.environments) if rt.environments else "All / Global"
                print(f"  {rt.id:6s} {rt.display_name:30s} {str(rt.field_count):8s} {envs_str:20s} {rt.visual_family}")
        print()
    except Exception as e:
        print(f"Error searching request templates: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_request_template_get_cli(args):
    engine = make_engine()
    template_id = args.template_id
    print(f"\n[CLI] Retrieving Request Template: '{template_id}'...")
    try:
        detail = engine.get_request_template(template_id)
        rt = detail.summary
        print(f"\n=== REQUEST TEMPLATE: {rt.display_name} ({rt.id}) ===")
        print(f"  ID                  : {rt.id}")
        print(f"  Resource Name       : {rt.name}")
        print(f"  Display Name        : {rt.display_name}")
        print(f"  Visual Family       : {rt.visual_family}")
        print(f"  Allow Description   : {'YES' if rt.allow_description else 'NO'}")
        if rt.environments:
            print(f"  Bound Environments ({len(rt.environments)}):")
            for env in rt.environments:
                print(f"    - {env}")
        else:
            print("  Bound Environments  : All / Global")
        print(f"\n--- Form Field Definitions ({len(detail.event_field_definitions)}) ---")
        if not detail.event_field_definitions:
            print("  No custom fields defined on template.")
        else:
            print(f"  {'FIELD NAME':25s} {'TYPE':12s} {'WATERMARK / PLACEHOLDER':30s} {'ENTITY TYPES'}")
            print("  " + "-" * 90)
            for f in detail.event_field_definitions:
                et_str = ", ".join(f.entity_types) if f.entity_types else "None"
                print(f"  {f.name:25s} {f.field_type:12s} {f.watermark:30s} {et_str}")
        print()
    except Exception as e:
        print(f"Error retrieving request template: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_ingestion_connectors_cli(args):
    engine = make_engine()
    query = args.query
    integration = args.integration
    connector_id = args.connector_id
    environment = args.env
    enabled = args.enabled
    limit = args.limit
    print(f"\n[CLI] Searching SOAR Ingestion Connectors (query='{query}', integration='{integration}', connector_id='{connector_id}', env='{environment}', enabled_only={enabled}, limit={limit})...")
    try:
        batch = engine.search_soar_ingestion_connectors(
            query=query,
            integration=integration,
            connector_id=connector_id,
            environment=environment,
            enabled_only=enabled,
            limit=limit,
        )
        print(f"\n=== SOAR INGESTION CONNECTORS (Showing {len(batch.connectors)} of {batch.total_count}) ===")
        if not batch.connectors:
            print("  No ingestion connector instances matched criteria.")
        else:
            print(f"  {'ID':6s} {'DISPLAY NAME':34s} {'INTEGRATION':26s} {'INTERVAL':10s} {'ENABLED':9s} {'REMOTE':8s} {'ENVIRONMENT'}")
            print("  " + "-" * 115)
            for ic in batch.connectors:
                en_str = "YES" if ic.enabled else "NO"
                rem_str = "YES" if ic.remote else "NO"
                int_str = f"{ic.interval_seconds}s" if ic.interval_seconds else "N/A"
                env_str = ic.environment or "All / Global"
                print(f"  {ic.id:6s} {ic.display_name:34s} {ic.integration:26s} {int_str:10s} {en_str:9s} {rem_str:8s} {env_str}")
        print()
    except Exception as e:
        print(f"Error searching ingestion connectors: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_ingestion_connector_get_cli(args):
    engine = make_engine()
    instance_id = args.instance_id
    integration = args.integration
    connector_id = args.connector_id
    print(f"\n[CLI] Retrieving SOAR Ingestion Connector: '{instance_id}'...")
    try:
        detail = engine.get_soar_ingestion_connector(
            instance_id=instance_id,
            integration=integration,
            connector_id=connector_id,
        )
        c = detail.summary
        print(f"\n=== SOAR INGESTION CONNECTOR: {c.display_name} ({c.id}) ===")
        print(f"  ID                  : {c.id}")
        print(f"  Resource Name       : {c.name}")
        print(f"  Display Name        : {c.display_name}")
        print(f"  Identifier          : {c.identifier}")
        print(f"  Integration         : {c.integration}")
        print(f"  Connector ID        : {c.connector_id}")
        print(f"  Definition Name     : {c.connector_definition_name}")
        print(f"  Environment         : {c.environment or 'All / Global'}")
        print(f"  Enabled             : {'YES' if c.enabled else 'NO'}")
        print(f"  Remote Execution    : {'YES' if c.remote else 'NO'}")
        print(f"  Interval (seconds)  : {c.interval_seconds}")
        print(f"  Timeout (seconds)   : {detail.timeout_seconds or 'N/A'}")
        print(f"  Status              : {detail.status}")
        print(f"  Version             : {detail.version or 'N/A'} (Integration v{detail.integration_version or 'N/A'})")
        print(f"  Product Field Name  : {detail.product_field_name or 'N/A'}")
        print(f"  Event Field Name    : {detail.event_field_name or 'N/A'}")
        if detail.documentation_link:
            print(f"  Documentation Link  : {detail.documentation_link}")
        if detail.description:
            print(f"  Description         : {detail.description}")
        if detail.parameters:
            print(f"\n--- Connector Parameters ({len(detail.parameters)}) ---")
            for idx, p in enumerate(detail.parameters, 1):
                p_name = p.get("name", p.get("displayName", "param"))
                p_val = p.get("value", "<hidden/empty>")
                p_type = p.get("type", "STRING")
                print(f"  [{idx}] {p_name} ({p_type}): {p_val}")
        print()
    except Exception as e:
        print(f"Error retrieving ingestion connector: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_webhooks_cli(args):
    engine = make_engine()
    query = args.query
    environment = args.env
    enabled = args.enabled
    limit = args.limit
    print(f"\n[CLI] Searching SOAR Event Ingestion Webhooks (query='{query}', env='{environment}', enabled_only={enabled}, limit={limit})...")
    try:
        batch = engine.search_soar_webhooks(
            query=query,
            environment=environment,
            enabled_only=enabled,
            limit=limit,
        )
        print(f"\n=== SOAR INGESTION WEBHOOKS (Showing {len(batch.webhooks)} of {batch.total_count}) ===")
        if not batch.webhooks:
            print("  No ingestion webhooks matched criteria.")
        else:
            print(f"  {'ID':38s} {'DISPLAY NAME':30s} {'ENABLED':9s} {'ENVIRONMENT':20s} {'DESCRIPTION'}")
            print("  " + "-" * 125)
            for wh in batch.webhooks:
                en_str = "YES" if wh.enabled else "NO"
                env_str = wh.environment or "All / Global"
                desc_short = (wh.description[:35] + "...") if len(wh.description) > 35 else wh.description
                print(f"  {wh.id:38s} {wh.display_name:30s} {en_str:9s} {env_str:20s} {desc_short}")
        print()
    except Exception as e:
        print(f"Error searching ingestion webhooks: {e}", file=sys.stderr)
        sys.exit(1)


def run_soar_webhook_get_cli(args):
    engine = make_engine()
    webhook_id = args.webhook_id
    print(f"\n[CLI] Retrieving SOAR Ingestion Webhook: '{webhook_id}'...")
    try:
        detail = engine.get_soar_webhook(webhook_id)
        wh = detail.summary
        print(f"\n=== SOAR INGESTION WEBHOOK: {wh.display_name} ===")
        print(f"  ID                  : {wh.id}")
        print(f"  Resource Name       : {wh.name}")
        print(f"  Display Name        : {wh.display_name}")
        print(f"  Environment         : {wh.environment or 'All / Global'}")
        print(f"  Enabled             : {'YES' if wh.enabled else 'NO'}")
        if wh.description:
            print(f"  Description         : {wh.description}")
        if detail.postfix:
            print(f"  Ingestion Path      : {detail.postfix}")
        print(f"\n--- Webhook JSON Schema Mapping ({len(detail.webhook_mapping)}) ---")
        if not detail.webhook_mapping:
            print("  No field mappings configured.")
        else:
            print(f"  {'TARGET FIELD':28s} {'EXTRACTION EXPRESSION'}")
            print("  " + "-" * 75)
            for k, v in detail.webhook_mapping.items():
                print(f"  {k:28s} {v}")
        print()
    except Exception as e:
        print(f"Error retrieving ingestion webhook: {e}", file=sys.stderr)
        sys.exit(1)


def run_case_config_cli(args):
    engine = make_engine()
    if args.config_action == "tags":
        query = args.query
        criteria = args.criteria
        limit = args.limit
        print(f"\n[CLI] Searching Case Tag Definitions (query='{query}', criteria='{criteria}')...")
        try:
            batch = engine.search_case_tag_definitions(query=query, match_criteria=criteria, limit=limit)
            print(f"\n=== CASE TAG DEFINITIONS (Showing {len(batch.tags)} of {batch.total_count}) ===")
            if not batch.tags:
                print("  No case tag definitions matched criteria.")
            else:
                print(f"  {'TAG ID':10s} {'DISPLAY NAME':36s} {'MATCH CRITERIA':20s} {'COMPARISON':12s} {'PRIORITY':8s} {'CAN TITLE'}")
                print("  " + "-" * 105)
                for t in batch.tags:
                    print(f"  {t.id:10s} {t.display_name:36s} {t.match_criteria:20s} {t.comparison_type:12s} {str(t.priority):8s} {'YES' if t.can_be_case_title else 'NO'}")
            print()
        except Exception as e:
            print(f"Error listing case tag definitions: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.config_action == "stages":
        limit = args.limit
        print(f"\n[CLI] Listing Case Stage Definitions...")
        try:
            batch = engine.list_case_stage_definitions(limit=limit)
            print(f"\n=== CASE STAGE DEFINITIONS ({len(batch.stages)}) ===")
            if not batch.stages:
                print("  No case stage definitions found.")
            else:
                print(f"  {'STAGE ID':10s} {'ORDER':8s} {'DISPLAY NAME'}")
                print("  " + "-" * 50)
                for s in batch.stages:
                    print(f"  {s.id:10s} {str(s.order):8s} {s.display_name}")
            print()
        except Exception as e:
            print(f"Error listing case stage definitions: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.config_action == "close-reasons":
        limit = args.limit
        print(f"\n[CLI] Listing Case Close Definitions...")
        try:
            batch = engine.list_case_close_definitions(limit=limit)
            print(f"\n=== CASE CLOSE DEFINITIONS ({len(batch.definitions)}) ===")
            if not batch.definitions:
                print("  No case close definitions found.")
            else:
                print(f"  {'ID':10s} {'CLOSE REASON':22s} {'ROOT CAUSE'}")
                print("  " + "-" * 60)
                for d in batch.definitions:
                    print(f"  {d.id:10s} {d.close_reason:22s} {d.root_cause}")
            print()
        except Exception as e:
            print(f"Error listing case close definitions: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.config_action == "close-params":
        limit = args.limit
        print(f"\n[CLI] Listing Close Case Dynamic Form Parameters...")
        try:
            batch = engine.list_case_close_dynamic_parameters(limit=limit)
            print(f"\n=== CLOSE CASE DYNAMIC PARAMETERS ({len(batch.parameters)}) ===")
            if not batch.parameters:
                print("  No close case dynamic parameters found.")
            else:
                print(f"  {'ORDER':8s} {'CUSTOM FIELD ID':18s} {'FIELD NAME':22s} {'TYPE':12s} {'OPTIONS / VALUES'}")
                print("  " + "-" * 85)
                for p in batch.parameters:
                    opts_str = ", ".join(p.allowed_values) if p.allowed_values else "(any)"
                    print(f"  {str(p.order):8s} {p.related_custom_field_id:18s} {p.custom_field_display_name:22s} {p.custom_field_type:12s} {opts_str}")
            print()
        except Exception as e:
            print(f"Error listing close case dynamic parameters: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.config_action == "title-rules":
        print(f"\n[CLI] Retrieving Case Title Setting Properties...")
        try:
            batch = engine.get_case_title_settings()
            print(f"\n=== CASE TITLE FORMATTING RULES ({len(batch.properties)} rules) ===")
            if not batch.properties:
                print("  No title formatting rules found.")
            else:
                print(f"  {'PRIORITY':10s} {'NAME / KEY':20s} {'EXPRESSION VALUE'}")
                print("  " + "-" * 60)
                for p in batch.properties:
                    print(f"  {p.display_name:10s} {p.property_key:20s} {p.value}")
            print()
        except Exception as e:
            print(f"Error retrieving case title settings: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.config_action == "views":
        query = args.query
        vtype = args.type
        limit = args.limit
        type_str = f"type={vtype}" if vtype else "all types"
        print(f"\n[CLI] Searching Case & Alert Views (query='{query}', {type_str})...")
        try:
            batch = engine.search_case_views(query=query, view_type=vtype, limit=limit)
            print(f"\n=== CASE & ALERT VIEWS (Showing {len(batch.views)} of {batch.total_count}) ===")
            if not batch.views:
                print("  No views matched search criteria.")
            else:
                print(f"  {'VIEW ID':10s} {'TYPE':24s} {'IDENTIFIER':38s} {'DISPLAY NAME'}")
                print("  " + "-" * 95)
                for v in batch.views:
                    vtype_disp = v.type or "CUSTOM"
                    print(f"  {v.id:10s} {vtype_disp:24s} {v.identifier:38s} {v.display_name}")
            print()
        except Exception as e:
            print(f"Error searching views: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.config_action == "view-get":
        view_id = args.view_id
        print(f"\n[CLI] Retrieving View Layout & Widgets: '{view_id}'...")
        try:
            detail = engine.get_case_view(view_id)
            v = detail.summary
            print(f"\n=== VIEW: {v.display_name} ===")
            print(f"  ID                  : {v.id}")
            print(f"  Identifier          : {v.identifier}")
            print(f"  Name                : {v.name}")
            print(f"  Type                : {v.type or 'CUSTOM'}")
            print(f"  Is Default          : {'YES' if v.is_default else 'NO'}")
            print(f"  Total Widgets       : {len(detail.widgets)}")

            if detail.widgets:
                print(f"\n--- Member Widgets & Layout Configuration ---")
                print(f"  {'ORDER':6s} {'TYPE':22s} {'WIDTH':12s} {'TITLE':26s} {'IDENTIFIER'}")
                print("  " + "-" * 110)
                for w in detail.widgets:
                    m = w.metadata
                    print(f"  {str(m.order):6s} {m.type:22s} {m.width:12s} {m.title:26s} {m.identifier}")
            print()
        except Exception as e:
            print(f"Error retrieving view: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.config_action == "custom-fields":
        query = args.query
        ftype = args.type
        scope = args.scope
        limit = args.limit
        print(f"\n[CLI] Searching Custom Fields (query='{query}', type='{ftype or 'ALL'}', scope='{scope or 'ALL'}')...")
        try:
            batch = engine.search_custom_fields(query=query, field_type=ftype, scope=scope, limit=limit)
            print(f"\n=== CUSTOM FIELDS (Showing {len(batch.custom_fields)} of {batch.total_count}) ===")
            if not batch.custom_fields:
                print("  No custom fields matched search criteria.")
            else:
                print(f"  {'ID':6s} {'TYPE':22s} {'SCOPE':10s} {'VALUES / OPTIONS':35s} {'DISPLAY NAME'}")
                print("  " + "-" * 105)
                for cf in batch.custom_fields:
                    vals_str = ", ".join(cf.values) if cf.values else "N/A"
                    if len(vals_str) > 33:
                        vals_str = vals_str[:30] + "..."
                    print(f"  {cf.id:6s} {cf.type:22s} {cf.scopes:10s} {vals_str:35s} {cf.display_name}")
            print()
        except Exception as e:
            print(f"Error searching custom fields: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.config_action == "custom-field-get":
        field_id = args.field_id
        print(f"\n[CLI] Retrieving Custom Field Definition: '{field_id}'...")
        try:
            detail = engine.get_custom_field(field_id)
            cf = detail.summary
            print(f"\n=== CUSTOM FIELD: {cf.display_name} ===")
            print(f"  ID                  : {cf.id}")
            print(f"  Resource Name       : {cf.name}")
            print(f"  Display Name        : {cf.display_name}")
            print(f"  Field Type          : {cf.type}")
            print(f"  Scope               : {cf.scopes}")
            print(f"  Values              : {cf.values if cf.values else 'N/A'}")

            if detail.ordered_values:
                print(f"\n--- Ordered Values / Options ---")
                for item in detail.ordered_values:
                    idx = item.get("orderIndex", 0)
                    val = item.get("value", "")
                    print(f"  [{idx}] {val}")
            print()
        except Exception as e:
            print(f"Error retrieving custom field: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.config_action == "calculated-fields":
        query = args.query
        limit = args.limit
        print(f"\n[CLI] Searching Calculated Fields (query='{query}')...")
        try:
            batch = engine.search_calculated_fields(query=query, limit=limit)
            print(f"\n=== CALCULATED FIELDS (Showing {len(batch.definitions)} of {batch.total_count}) ===")
            if not batch.definitions:
                print("  No calculated fields configured in tenant.")
            else:
                print(f"  {'ID':6s} {'TARGET FIELD':24s} {'ENABLED':8s} {'FORMULA'}")
                print("  " + "-" * 80)
                for d in batch.definitions:
                    en_str = "YES" if d.enabled else "NO"
                    print(f"  {d.id:6s} {d.target_field:24s} {en_str:8s} {d.formula}")
            print()
        except Exception as e:
            print(f"Error searching calculated fields: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.config_action == "calculated-field-get":
        definition_id = args.definition_id
        print(f"\n[CLI] Retrieving Calculated Field Definition: '{definition_id}'...")
        try:
            detail = engine.get_calculated_field(definition_id)
            d = detail.summary
            print(f"\n=== CALCULATED FIELD: {d.target_field} ===")
            print(f"  ID                  : {d.id}")
            print(f"  Name                : {d.name}")
            print(f"  Target Field        : {d.target_field}")
            print(f"  Formula             : {d.formula}")
            print(f"  Enabled             : {'YES' if d.enabled else 'NO'}")
            print(f"  Description         : {d.description or 'N/A'}")
            print()
        except Exception as e:
            print(f"Error retrieving calculated field: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.config_action == "alert-grouping-rules":
        query = args.query
        category = args.category
        limit = args.limit
        print(f"\n[CLI] Searching Alert Grouping Rules (query='{query}', category='{category}')...")
        try:
            batch = engine.search_alert_grouping_rules(query=query, category=category, limit=limit)
            print(f"\n=== ALERT GROUPING RULES (Showing {len(batch.rules)} of {batch.total_count}) ===")
            if not batch.rules:
                print("  No alert grouping rules matched criteria.")
            else:
                print(f"  {'ID':6s} {'CATEGORY':18s} {'GROUPING TYPE':30s} {'ENTITIES / DETAILS'}")
                print("  " + "-" * 90)
                for r in batch.rules:
                    if r.entity_types:
                        info_str = f"{len(r.entity_types)} entity types ({', '.join(r.entity_types[:3])}{'...' if len(r.entity_types) > 3 else ''})"
                    else:
                        info_str = f"{r.category_details_count} target details"
                    print(f"  {r.id:6s} {r.category:18s} {r.grouping_type:30s} {info_str}")
            print()
        except Exception as e:
            print(f"Error searching alert grouping rules: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.config_action == "alert-grouping-rule-get":
        rule_id = args.rule_id
        print(f"\n[CLI] Retrieving Alert Grouping Rule: '{rule_id}'...")
        try:
            detail = engine.get_alert_grouping_rule(rule_id)
            r = detail.summary
            print(f"\n=== ALERT GROUPING RULE: Rule {r.id} ({r.category}) ===")
            print(f"  ID                  : {r.id}")
            print(f"  Name                : {r.name}")
            print(f"  Category            : {r.category}")
            print(f"  Grouping Type       : {r.grouping_type}")
            if r.entity_types:
                print(f"  Entity Types ({len(r.entity_types)}):")
                for et in r.entity_types:
                    print(f"    - {et}")
            if detail.category_details:
                print(f"  Category Details ({len(detail.category_details)}):")
                for cd in detail.category_details:
                    print(f"    - {cd.identifier:40s} ({cd.display_name})")
            print()
        except Exception as e:
            print(f"Error retrieving alert grouping rule: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.config_action == "alert-grouping-settings":
        print(f"\n[CLI] Retrieving Global Alert Grouping Configuration Parameters...")
        try:
            batch = engine.get_alert_grouping_settings()
            print(f"\n=== ALERT GROUPING SETTINGS ({len(batch.properties)} properties) ===")
            if not batch.properties:
                print("  No alert grouping settings returned.")
            else:
                print(f"  {'PROPERTY KEY':42s} {'DISPLAY NAME':40s} {'VALUE'}")
                print("  " + "-" * 105)
                for p in batch.properties:
                    print(f"  {p.property_key:42s} {p.display_name:40s} {p.value}")
            print()
        except Exception as e:
            print(f"Error retrieving alert grouping settings: {e}", file=sys.stderr)
            sys.exit(1)
