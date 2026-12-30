"""CLI commands: Tenant settings: managed domain, preview features, data RBAC, enrichment, SIEM settings."""

import sys




from secops_engine_sdk.clients.cli._common import make_engine
from secops_engine_sdk.clients.cli.commands.cases import run_tina_cli


def add_domain_parser(subparsers):
    # Managed Domain Settings command
    domain_parser = subparsers.add_parser("domain", help="View approved managed email domains")
    domain_sub = domain_parser.add_subparsers(dest="domain_action", required=True)
    domain_list = domain_sub.add_parser("list", help="List approved email domains")


def add_preview_parser(subparsers):
    # Preview Features command
    preview_cmd = subparsers.add_parser("preview", help="Discover customer preview features and enablement states")
    preview_sub = preview_cmd.add_subparsers(dest="preview_action", required=True)

    preview_list = preview_sub.add_parser("list", help="List and filter tenant preview features")
    preview_list.add_argument("query", nargs="?", default="", help="Optional keyword filter")
    preview_list.add_argument("--enabled-only", "-e", action="store_true", default=False, help="Filter for only enabled features")
    preview_list.add_argument("--limit", type=int, default=100, help="Results limit (default: 100)")

    preview_get = preview_sub.add_parser("get", help="Get preview feature details and retirement date")
    preview_get.add_argument("feature_id", help="Preview feature ID")


def add_rbac_parser(subparsers):
    # Data RBAC command
    rbac_cmd = subparsers.add_parser("rbac", help="Inspect Data Access RBAC scopes, labels, and SOAR environments")
    rbac_sub = rbac_cmd.add_subparsers(dest="rbac_action", required=True)

    rbac_scopes = rbac_sub.add_parser("scopes", help="List and search Data Access Scopes")
    rbac_scopes.add_argument("query", nargs="?", default="", help="Optional keyword filter")
    rbac_scopes.add_argument("--limit", type=int, default=100, help="Results limit (default: 100)")

    rbac_scope_get = rbac_sub.add_parser("scope-get", help="Get deep configuration of a Data Access Scope")
    rbac_scope_get.add_argument("scope_id", help="Data Access Scope ID (e.g. compliance-analyst)")

    rbac_labels = rbac_sub.add_parser("labels", help="List and search Data Access Labels and UDM queries")
    rbac_labels.add_argument("query", nargs="?", default="", help="Optional keyword filter")
    rbac_labels.add_argument("--limit", type=int, default=100, help="Results limit (default: 100)")

    rbac_label_get = rbac_sub.add_parser("label-get", help="Get full configuration of a Data Access Label")
    rbac_label_get.add_argument("label_id", help="Data Access Label ID (e.g. pci)")

    rbac_envs = rbac_sub.add_parser("environments", help="List SOAR multi-tenant environments and bound Data RBAC Scopes")
    rbac_envs.add_argument("query", nargs="?", default="", help="Optional keyword filter")
    rbac_envs.add_argument("--limit", type=int, default=100, help="Results limit (default: 100)")


def add_enrichment_parser(subparsers):
    # Enrichment command
    enrichment_cmd = subparsers.add_parser("enrichment", help="Explore available enrichment combinations and deployed controls")
    enrichment_sub = enrichment_cmd.add_subparsers(dest="enrichment_action", required=True)

    enr_comb = enrichment_sub.add_parser("combinations", help="List available entity enrichment combinations")
    enr_comb.add_argument("enrichment_type", nargs="?", default="ALL", help="Enrichment type filter (USER_ENRICHMENT, ASSET_ENRICHMENT, GEO_IP_ENRICHMENT, GOOGLE_THREAT_INTEL_ENRICHMENT, or ALL)")
    enr_comb.add_argument("--target-log-type", "-t", default="", help="Filter by target log type")
    enr_comb.add_argument("--limit", type=int, default=100, help="Results limit (default: 100)")

    enr_ctrls = enrichment_sub.add_parser("controls", help="List and search deployed enrichment controls")
    enr_ctrls.add_argument("query", nargs="?", default="", help="Optional keyword filter")
    enr_ctrls.add_argument("--type", "-t", default="ALL", help="Filter by enrichment type (e.g. GEO_IP_ENRICHMENT)")
    enr_ctrls.add_argument("--limit", type=int, default=100, help="Results limit (default: 100)")

    enr_get = enrichment_sub.add_parser("control-get", help="Get deep configuration of a deployed enrichment control")
    enr_get.add_argument("control_id", help="Enrichment control ID or resource name")


def add_siem_parser(subparsers):
    # SIEM Settings command
    siem_cmd = subparsers.add_parser("siem", help="Inspect SIEM settings: agent settings, UEBA risk config, tenant instance")
    siem_sub = siem_cmd.add_subparsers(dest="siem_action", required=True)

    siem_agent = siem_sub.add_parser("agent-settings", help="Get Gemini Triage & Investigation Agent settings")
    siem_risk = siem_sub.add_parser("risk-config", help="Get UEBA Entity Risk Scoring configuration")
    siem_tenant = siem_sub.add_parser("tenant", help="Get root tenant instance details and configuration")
    siem_tinas = siem_sub.add_parser("tina-investigations", aliases=["investigations", "tinas"], help="List Gemini Triage & Investigation Agent (TINA) reports")
    siem_tinas.add_argument("--limit", type=int, default=25, help="Maximum number of investigations to display (default: 25)")
    siem_tinas.add_argument("--filter", help="Filter expression (e.g. 'verdict = \"TRUE_POSITIVE\"')")
    siem_tinas.add_argument("--order-by", default="start_time desc", help="Sort order (default: 'start_time desc')")

    siem_tina = siem_sub.add_parser("tina-investigation", aliases=["investigation", "tina"], help="Retrieve detailed Gemini TINA investigation report")
    siem_tina.add_argument("investigation_id", help="Investigation UUID or full resource path")


def run_domain_cli(args):
    engine = make_engine()
    print("\n[CLI] Fetching Approved Managed Email Domains...")
    try:
        settings = engine.get_managed_domain_settings()
        print(f"\n=== APPROVED MANAGED EMAIL DOMAINS ({len(settings.domains)}) ===")
        if not settings.domains:
            print("  No approved email domains configured.")
        else:
            print(f"  {'DOMAIN':30s} {'ADDED TIME':30s} {'ADDED BY':30s}")
            print("  " + "-" * 90)
            for d in settings.domains:
                print(f"  {d.domain:30s} {d.added_time:30s} {d.added_by:30s}")
        print()
    except Exception as e:
        print(f"Error fetching managed domain settings: {e}", file=sys.stderr)
        sys.exit(1)


def run_preview_cli(args):
    engine = make_engine()
    if args.preview_action == "list":
        query = args.query
        enabled_only = args.enabled_only
        limit = args.limit

        filter_desc = f"enabled_only={enabled_only}"
        if query:
            filter_desc += f", query='{query}'"
        print(f"\n[CLI] Listing Tenant Preview Features ({filter_desc})...")
        try:
            batch = engine.list_preview_features(
                enabled_only=enabled_only,
                query=query,
                limit=limit,
            )
            print(f"\n=== PREVIEW FEATURES (Showing {len(batch.features)} of {batch.total_count}, Enabled: {batch.enabled_count}) ===")
            if not batch.features:
                print("  No preview features matched search criteria.")
            else:
                print(f"  {'FEATURE ID':40s} {'ENABLED':8s} {'STAGE':30s} {'DISPLAY NAME'}")
                print("  " + "-" * 110)
                for f in batch.features:
                    en_str = "YES" if f.enabled else "NO"
                    print(f"  {f.id:40s} {en_str:8s} {f.stage:30s} {f.display_name}")
            print()
        except Exception as e:
            print(f"Error listing preview features: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.preview_action == "get":
        target = args.feature_id
        print(f"\n[CLI] Retrieving Preview Feature: '{target}'...")
        try:
            f = engine.get_preview_feature(target)
            print(f"\n=== PREVIEW FEATURE: {f.display_name} ===")
            print(f"  ID                  : {f.id}")
            print(f"  Name                : {f.name}")
            print(f"  Display Name        : {f.display_name}")
            print(f"  Enabled             : {f.enabled}")
            print(f"  Stage               : {f.stage}")
            print(f"  Public Doc Link     : {f.public_documentation_link or 'N/A'}")
            if f.expected_retirement_date:
                r_date = f"{f.expected_retirement_date.get('year')}-{f.expected_retirement_date.get('month'):02d}-{f.expected_retirement_date.get('day'):02d}"
                print(f"  Retirement Date     : {r_date}")
            print(f"  Update Time         : {f.update_time or 'N/A'}")
            print(f"  Description         : {f.description}")
            print()
        except Exception as e:
            print(f"Error fetching preview feature: {e}", file=sys.stderr)
            sys.exit(1)


def run_rbac_cli(args):
    engine = make_engine()
    if args.rbac_action == "scopes":
        query = args.query
        limit = args.limit
        print(f"\n[CLI] Searching Data Access Scopes (query='{query}')...")
        try:
            batch = engine.search_data_access_scopes(query=query, limit=limit)
            print(f"\n=== DATA ACCESS SCOPES (Showing {len(batch.scopes)} of {batch.total_count}, Global Granted: {batch.global_scope_granted}) ===")
            if not batch.scopes:
                print("  No data access scopes matched search criteria.")
            else:
                print(f"  {'SCOPE ID':28s} {'ALLOW ALL':10s} {'ALLOWED':8s} {'DENIED':8s} {'DISPLAY NAME'}")
                print("  " + "-" * 90)
                for s in batch.scopes:
                    allow_all_str = "YES" if s.allow_all else "NO"
                    print(f"  {s.id:28s} {allow_all_str:10s} {s.allowed_labels_count:<8d} {s.denied_labels_count:<8d} {s.display_name}")
            print()
        except Exception as e:
            print(f"Error listing data access scopes: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.rbac_action == "scope-get":
        target = args.scope_id
        print(f"\n[CLI] Retrieving Data Access Scope: '{target}'...")
        try:
            detail = engine.get_data_access_scope(target)
            s = detail.summary
            print(f"\n=== DATA ACCESS SCOPE: {s.display_name} ===")
            print(f"  ID                  : {s.id}")
            print(f"  Name                : {s.name}")
            print(f"  Display Name        : {s.display_name}")
            print(f"  Allow All           : {s.allow_all}")
            print(f"  Author              : {s.author}")
            print(f"  Last Editor         : {s.last_editor}")
            print(f"  Create Time         : {s.create_time}")
            print(f"  Update Time         : {s.update_time}")
            print(f"  Description         : {s.description}")

            if detail.allowed_data_access_labels:
                print("\n--- Allowed Data Access Labels ---")
                for lbl in detail.allowed_data_access_labels:
                    disp = lbl.get("displayName", "")
                    ingest = lbl.get("ingestionLabel", {})
                    ing_str = f" [Ingestion: {ingest.get('ingestionLabelKey')}={ingest.get('ingestionLabelValue')}]" if ingest else ""
                    print(f"  - {disp}{ing_str}")

            if detail.denied_data_access_labels:
                print("\n--- Denied Data Access Labels ---")
                for lbl in detail.denied_data_access_labels:
                    disp = lbl.get("displayName", "")
                    print(f"  - {disp}")
            print()
        except Exception as e:
            print(f"Error fetching data access scope: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.rbac_action == "labels":
        query = args.query
        limit = args.limit
        print(f"\n[CLI] Searching Data Access Labels (query='{query}')...")
        try:
            batch = engine.search_data_access_labels(query=query, limit=limit)
            print(f"\n=== DATA ACCESS LABELS (Showing {len(batch.labels)} of {batch.total_count}) ===")
            if not batch.labels:
                print("  No data access labels matched search criteria.")
            else:
                print(f"  {'LABEL ID':28s} {'DISPLAY NAME':28s} {'UDM QUERY'}")
                print("  " + "-" * 100)
                for l in batch.labels:
                    q_single = l.udm_query.replace("\n", " ")[:40]
                    print(f"  {l.id:28s} {l.display_name:28s} {q_single}")
            print()
        except Exception as e:
            print(f"Error listing data access labels: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.rbac_action == "label-get":
        target = args.label_id
        print(f"\n[CLI] Retrieving Data Access Label: '{target}'...")
        try:
            detail = engine.get_data_access_label(target)
            l = detail.summary
            print(f"\n=== DATA ACCESS LABEL: {l.display_name} ===")
            print(f"  ID                  : {l.id}")
            print(f"  Name                : {l.name}")
            print(f"  Display Name        : {l.display_name}")
            print(f"  Author              : {l.author}")
            print(f"  Last Editor         : {l.last_editor}")
            print(f"  Create Time         : {l.create_time}")
            print(f"  Update Time         : {l.update_time}")
            print(f"  Description         : {l.description}")
            print(f"\n--- UDM Filter Query ---")
            print(l.udm_query)
            print()
        except Exception as e:
            print(f"Error fetching data access label: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.rbac_action == "environments":
        query = args.query
        limit = args.limit
        print(f"\n[CLI] Searching SOAR Multi-Tenant Environments (query='{query}')...")
        try:
            batch = engine.search_environment_scopes(query=query, limit=limit)
            print(f"\n=== SOAR ENVIRONMENTS & DATA RBAC SCOPES (Showing {len(batch.environments)} of {batch.total_count}) ===")
            if not batch.environments:
                print("  No environments matched search criteria.")
            else:
                print(f"  {'ENV ID':10s} {'DISPLAY NAME':25s} {'DATA ACCESS SCOPES':35s} {'CONTACT'}")
                print("  " + "-" * 100)
                for env in batch.environments:
                    scopes_str = ", ".join(env.data_access_scopes) if env.data_access_scopes else "[] (Global/Default)"
                    print(f"  {env.id:10s} {env.display_name:25s} {scopes_str:35s} {env.contact or 'N/A'}")
            print()
        except Exception as e:
            print(f"Error listing environments: {e}", file=sys.stderr)
            sys.exit(1)


def run_enrichment_cli(args):
    engine = make_engine()
    if args.enrichment_action == "combinations":
        etype = args.enrichment_type
        target_lt = args.target_log_type
        limit = args.limit

        filter_desc = f"type={etype}"
        if target_lt:
            filter_desc += f", target_log_type='{target_lt}'"
        print(f"\n[CLI] Listing Enrichment Combinations ({filter_desc})...")
        try:
            batch = engine.list_enrichment_combinations(
                enrichment_type=etype,
                target_log_type=target_lt,
                limit=limit,
            )
            print(f"\n=== ENRICHMENT COMBINATIONS (Showing {len(batch.records)} of {batch.total_count}) ===")
            if not batch.records:
                print("  No enrichment combinations matched search criteria.")
            else:
                print(f"  {'ENRICHMENT TYPE':36s} {'TARGET LOG TYPE':28s} {'SOURCE LOG / SERVICE'}")
                print("  " + "-" * 100)
                for r in batch.records:
                    src_str = r.external_source or r.source_log_type or "N/A"
                    print(f"  {r.enrichment_type:36s} {r.target_log_type:28s} {src_str}")
            print()
        except Exception as e:
            print(f"Error listing enrichment combinations: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.enrichment_action == "controls":
        query = args.query
        etype = args.type
        limit = args.limit

        print(f"\n[CLI] Searching Deployed Enrichment Controls (query='{query}', type={etype})...")
        try:
            batch = engine.search_enrichment_controls(
                query=query,
                enrichment_type=etype,
                limit=limit,
            )
            print(f"\n=== DEPLOYED ENRICHMENT CONTROLS (Showing {len(batch.controls)} of {batch.total_count}) ===")
            if not batch.controls:
                print("  No deployed enrichment controls found.")
            else:
                print(f"  {'CONTROL ID':40s} {'TYPE':28s} {'TARGET LOG TYPE':24s} {'TIMING RECORDS'}")
                print("  " + "-" * 110)
                for c in batch.controls:
                    print(f"  {c.id:40s} {c.enrichment_type:28s} {c.target_log_type:24s} {c.records_count} record(s)")
            print()
        except Exception as e:
            print(f"Error listing enrichment controls: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.enrichment_action == "control-get":
        target = args.control_id
        print(f"\n[CLI] Retrieving Deployed Enrichment Control: '{target}'...")
        try:
            detail = engine.get_enrichment_control(target)
            c = detail.summary
            print(f"\n=== ENRICHMENT CONTROL: {c.id} ===")
            print(f"  Name                : {c.name}")
            print(f"  Enrichment Type     : {c.enrichment_type}")
            print(f"  Target Log Type     : {c.target_log_type}")
            print(f"  Source              : {c.source}")
            print(f"  Description         : {c.description or 'N/A'}")
            print(f"  Timing Records      : {len(detail.records)}")
            for idx, rec in enumerate(detail.records, 1):
                tr = rec.get("timeRange", {})
                print(f"    [{idx}] Start: {tr.get('startTime', 'N/A')}, End: {tr.get('endTime', 'N/A')}")
                if rec.get("description"):
                    print(f"        Description: {rec.get('description')}")
            print()
        except Exception as e:
            print(f"Error fetching enrichment control: {e}", file=sys.stderr)
            sys.exit(1)


def run_siem_cli(args):
    engine = make_engine()
    if args.siem_action == "agent-settings":
        print(f"\n[CLI] Retrieving Gemini Triage & Investigation Agent Settings...")
        try:
            settings = engine.get_agent_settings()
            print(f"\n=== GEMINI TRIAGE & INVESTIGATION AGENT SETTINGS ===")
            print(f"  Name                        : {settings.name}")
            print(f"  Auto Investigation Enabled  : {'YES' if settings.auto_investigation_enabled else 'NO'}")
            print(f"  Alert Filter Expression     : {settings.alert_filter or 'N/A'}")
            print(f"  Auto Investigation Delay    : {settings.auto_investigation_delay or 'N/A'}")
            print(f"  Auto Quota Limit            : {settings.auto_quota_limit or 'N/A'}")
            print(f"  Manual Quota Limit          : {settings.manual_quota_limit or 'N/A'}")
            print()
        except Exception as e:
            print(f"Error retrieving agent settings: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.siem_action == "risk-config":
        print(f"\n[CLI] Retrieving UEBA Entity Risk Scoring Configuration...")
        try:
            risk = engine.get_entity_risk_config()
            print(f"\n=== ENTITY RISK SCORING CONFIGURATION ===")
            print(f"  Name                        : {risk.name}")
            print(f"  Default Detection Risk Score: {risk.default_detection_risk_score}")
            print(f"  Default Alert Risk Score    : {risk.default_alert_risk_score}")
            print(f"  Default Weighting Factor    : {risk.default_weighting_factor}")
            print(f"  Default Closed Alert Coeff  : {risk.default_closed_alert_coefficient}")
            print()
        except Exception as e:
            print(f"Error retrieving entity risk config: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.siem_action == "tenant":
        print(f"\n[CLI] Retrieving Root Tenant Instance Details...")
        try:
            tenant = engine.get_tenant_instance()
            print(f"\n=== SEC OPS TENANT INSTANCE: {tenant.customer_code} ===")
            print(f"  ID                          : {tenant.id}")
            print(f"  Name                        : {tenant.name}")
            print(f"  State                       : {tenant.state}")
            print(f"  Customer Code               : {tenant.customer_code}")
            print(f"  Display Name                : {tenant.display_name or 'N/A'}")
            print(f"  Create Time                 : {tenant.create_time or 'N/A'}")
            print(f"  SecOps UI Enabled           : {'YES' if tenant.secops_ui_enabled else 'NO'}")
            print(f"  Data RBAC Enabled           : {'YES' if tenant.data_rbac_enabled else 'NO'}")
            print(f"  Triage Agent Enabled        : {'YES' if tenant.triage_agent_enabled else 'NO'}")
            print(f"  SecOps URLs                 : {', '.join(tenant.secops_urls)}")
            if tenant.frontend_paths:
                print(f"  Frontend Path Configs       : {len(tenant.frontend_paths)} configured")
            print()
        except Exception as e:
            print(f"Error retrieving tenant details: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.siem_action in ("tina-investigations", "tinas", "investigations", "tina-investigation", "tina", "investigation"):
        run_tina_cli(args)
