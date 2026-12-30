"""CLI commands: Playbooks, integrations, jobs, and marketplace integrations."""

import os
import sys




from secops_engine_sdk.clients.cli._common import make_engine


def add_playbook_parser(subparsers):
    # Playbook command
    playbook_parser = subparsers.add_parser("playbook", help="Search playbooks, view steps, and list categories")
    playbook_sub = playbook_parser.add_subparsers(dest="playbook_action", required=True)

    pb_search = playbook_sub.add_parser("search", help="Search and filter SOAR playbooks")
    pb_search.add_argument("query", nargs="?", default="", help="Keyword query (matches name, creator, ID)")
    pb_search.add_argument("--category", "-c", help="Filter by category (e.g. GSA, Blocks, Cymbal)")
    pb_search.add_argument("--type", "-t", choices=["REGULAR", "NESTED"], help="Filter by playbook type")
    pb_search.add_argument("--enabled", action="store_true", default=None, help="Filter only enabled playbooks")
    pb_search.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")

    pb_list = playbook_sub.add_parser("list", help="List all SOAR playbooks")
    pb_list.add_argument("--category", "-c", help="Filter by category")
    pb_list.add_argument("--type", "-t", choices=["REGULAR", "NESTED"], help="Filter by playbook type")
    pb_list.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")

    pb_get = playbook_sub.add_parser("get", help="Get full playbook details, trigger, and step DAG")
    pb_get.add_argument("identifier", help="Playbook UUID identifier or numeric ID (e.g. 2277)")

    pb_audit = playbook_sub.add_parser("audit", help="Audit all playbooks & blocks, priorities, enabled status, and environment mappings")
    pb_audit.add_argument("--type", "-t", choices=["REGULAR", "NESTED"], help="Filter by playbook type (REGULAR or NESTED)")
    pb_audit.add_argument("--environment", "-e", help="Filter by SOC environment name")
    pb_audit.add_argument("--category", "-c", help="Filter by category folder")
    pb_audit.add_argument("--enabled", action="store_true", help="Filter for enabled workflows only")
    pb_audit.add_argument("--disabled", action="store_true", help="Filter for disabled workflows only")
    pb_audit.add_argument("--limit", type=int, default=500, help="Maximum workflows to retrieve (default: 500)")
    pb_audit.add_argument("--out", "-o", help="Optional path to output JSON report file")
    pb_audit.add_argument("--json", action="store_true", help="Print raw JSON output")

    pb_health = playbook_sub.add_parser("audit-health", help="Comprehensive SOAR Playbook Health Check, failure triage, faulted action hotspots, and queue latency using native Playbook Dashboard telemetry")
    pb_health.add_argument("--days", "-d", type=int, default=7, help="Evaluation lookback period in days (default: 7)")
    pb_health.add_argument("--no-deep-scan", action="store_true", help="Skip deep query analytics and run inventory-only audit")
    pb_health.add_argument("--fail-threshold", type=float, default=15.0, help="Failure percentage threshold for high risk findings (default: 15.0)")
    pb_health.add_argument("--slow-threshold", type=float, default=3.0, help="Runtime duration threshold in minutes for slow playbooks (default: 3.0)")
    pb_health.add_argument("--out", "-o", help="Optional path to output JSON report file")
    pb_health.add_argument("--json", action="store_true", help="Print raw JSON output")

    pb_cats = playbook_sub.add_parser("categories", help="List all SOAR playbook categories/folders")

    pb_attach = playbook_sub.add_parser("attach", help="Manually attach and start a playbook on one alert of a case")
    pb_attach.add_argument("playbook", help="Playbook name exactly as shown in the playbook list")
    pb_attach.add_argument("--case", required=True, help="Numeric case ID")
    pb_attach.add_argument("--alert-group", required=True, help="Alert group identifier of the target alert")
    pb_attach.add_argument("--alert", required=True, help="Alert identifier of the target alert")
    pb_attach.add_argument("--identifier", help="Playbook UUID, to disambiguate playbooks that share a name")
    pb_attach.add_argument("--manual", action="store_true", default=False, help="Attach without starting automatic execution")


def add_integration_parser(subparsers):
    # Integration command
    int_parser = subparsers.add_parser("integration", help="Search integrations, view instances, and inspect remote agents")
    int_sub = int_parser.add_subparsers(dest="integration_action", required=True)

    int_search = int_sub.add_parser("search", help="Search and filter SOAR integrations")
    int_search.add_argument("query", nargs="?", default="", help="Keyword query (matches identifier, name, description)")
    int_search.add_argument("--env", help="Filter integrations configured for a specific environment (or '*' for global)")
    int_search.add_argument("--configured", action="store_true", default=None, help="Filter only configured integrations")
    int_search.add_argument("--certified", action="store_true", default=None, help="Filter only certified integrations")
    int_search.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")

    int_list = int_sub.add_parser("list", help="List all SOAR integrations")
    int_list.add_argument("--env", help="Filter integrations configured for a specific environment")
    int_list.add_argument("--configured", action="store_true", default=None, help="Filter only configured integrations")
    int_list.add_argument("--certified", action="store_true", default=None, help="Filter only certified integrations")
    int_list.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")

    int_get = int_sub.add_parser("get", help="Get full integration details, instances, remote agents, and docs")
    int_get.add_argument("identifier", help="Integration identifier (e.g. CrowdStrikeFalcon, GoogleSecOpsAiAgents)")

    int_inst = int_sub.add_parser("instances", help="List configured integration instances across environments")
    int_inst.add_argument("--integration", "-i", help="Filter by integration identifier")
    int_inst.add_argument("--env", "-e", help="Filter by environment (e.g. 'Default Environment', 'Cymbal', '*')")

    int_actions = int_sub.add_parser(
        "actions",
        help="List actions of installed integrations, with configured-instance (runnable) status",
    )
    int_actions.add_argument("--integration", "-i", default="-",
                             help="Integration identifier (default: '-' for all installed integrations)")
    int_actions.add_argument("--name", help="Exact action display name")
    int_actions.add_argument("--custom", action="store_true", default=None, help="Only custom actions")
    int_actions.add_argument("--enabled-only", action="store_true", default=False, help="Only enabled actions")
    int_actions.add_argument("--runnable-only", action="store_true", default=False,
                             help="Only actions that are enabled and have a configured integration instance")
    int_actions.add_argument("--env", "-e", help="Evaluate runnable for this environment ('*' instances always count)")
    int_actions.add_argument("--filter", help="Raw server filter, Field=value form (e.g. 'Author=\"Admin\"')")
    int_actions.add_argument("--order-by", help="e.g. 'DisplayName asc'")
    int_actions.add_argument("--limit", type=int, default=1000, help="Maximum actions returned (default: 1000)")
    int_actions.add_argument("--json", action="store_true", help="Output raw JSON")

    int_agents = int_sub.add_parser("agents", help="List remote execution proxy agents")
    int_agents.add_argument("--active-only", action="store_true", default=False, help="Filter only active agents")

    int_affected = int_sub.add_parser("affected-items", help="Inspect downstream playbooks affected by an integration instance")
    int_affected.add_argument("integration", help="Integration identifier (e.g. GoogleChronicle, AWSEC2)")
    int_affected.add_argument("instance", help="Integration instance ID or resource name")

    int_del = int_sub.add_parser("delete-instance", help="Delete a configured integration instance")
    int_del.add_argument("integration", help="Integration identifier (e.g. GoogleChronicle, AWSEC2)")
    int_del.add_argument("instance", help="Integration instance ID or resource name")
    int_del.add_argument("--force", "-f", action="store_true", default=False, help="Force deletion even if downstream playbooks are affected")

    int_create = int_sub.add_parser("create-instance", help="Create an integration instance scoped to one environment")
    int_create.add_argument("integration", help="Integration identifier (e.g. GoogleCloudIAM, Okta)")
    int_create.add_argument("--env", "-e", required=True, help="Environment name, or '*' for all environments")
    int_create.add_argument("--name", "-n", required=True, help="Display name for the new instance")
    int_create.add_argument("--description", help="Optional description")

    int_update = int_sub.add_parser("update-instance", help="Set parameter values on an integration instance")
    int_update.add_argument("integration", help="Integration identifier (e.g. GoogleCloudIAM, Okta)")
    int_update.add_argument("instance", help="Integration instance ID or resource name")
    int_update.add_argument("--set", dest="set_values", action="append", default=[], metavar="NAME=VALUE", help="Set a parameter by display name (repeatable). Do not use for secrets; use --set-env.")
    int_update.add_argument("--set-env", dest="set_env_values", action="append", default=[], metavar="NAME=ENV_VAR", help="Set a parameter from an environment variable, keeping the value off the command line (repeatable)")


def add_job_parser(subparsers):
    # Job command
    job_parser = subparsers.add_parser("job", help="Search scheduled jobs, inspect instances, and view execution logs")
    job_sub = job_parser.add_subparsers(dest="job_action", required=True)

    job_search = job_sub.add_parser("search", help="Search and filter SOAR scheduled jobs")
    job_search.add_argument("query", nargs="?", default="", help="Keyword query (matches display name, description, integration)")
    job_search.add_argument("--integration", "-i", help="Filter by integration name (e.g. Demoverse, Splunk)")
    job_search.add_argument("--enabled", action="store_true", default=None, help="Filter only enabled jobs")
    job_search.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")

    job_list = job_sub.add_parser("list", help="List all SOAR scheduled jobs")
    job_list.add_argument("--integration", "-i", help="Filter by integration name")
    job_list.add_argument("--enabled", action="store_true", default=None, help="Filter only enabled jobs")
    job_list.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")

    job_get = job_sub.add_parser("get", help="Get full details for a job including runtime instances and logs")
    job_get.add_argument("integration", help="Integration identifier (e.g. Demoverse)")
    job_get.add_argument("job_id", help="Job numeric ID (e.g. 667)")

    job_inst = job_sub.add_parser("instances", help="List runtime job instances across environments")
    job_inst.add_argument("--integration", "-i", help="Filter by integration identifier")
    job_inst.add_argument("--job-id", "-j", help="Filter by job ID")

    job_logs = job_sub.add_parser("logs", help="Get execution run history and logs for a job instance")
    job_logs.add_argument("instance_id", help="Job instance numeric ID (e.g. 80)")
    job_logs.add_argument("--limit", type=int, default=10, help="Number of log runs to retrieve (default: 10)")


def add_marketplace_parser(subparsers):
    # Marketplace Response Integrations command
    mp_parser = subparsers.add_parser("marketplace", help="Search Content Hub Marketplace Response Integrations, compare version diffs, and inspect affected playbooks")
    mp_sub = mp_parser.add_subparsers(dest="mp_action", required=True)

    mp_search = mp_sub.add_parser("search", help="Search and filter Marketplace Response Integrations")
    mp_search.add_argument("query", nargs="?", default="", help="Keyword query (matches identifier, title, description, categories)")
    mp_search.add_argument("--category", "-c", help="Filter by category (e.g. 'Cloud', 'EDR', 'Email Security')")
    mp_search.add_argument("--installed", action="store_true", default=None, help="Filter only installed integrations")
    mp_search.add_argument("--updates", action="store_true", default=None, help="Filter integrations with updates available")
    mp_search.add_argument("--certified", action="store_true", default=None, help="Filter certified integrations")
    mp_search.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")

    mp_list = mp_sub.add_parser("list", help="List Marketplace Response Integrations")
    mp_list.add_argument("query", nargs="?", default="", help="Optional keyword filter")
    mp_list.add_argument("--category", "-c", help="Filter by category")
    mp_list.add_argument("--installed", action="store_true", default=None, help="Filter only installed integrations")
    mp_list.add_argument("--updates", action="store_true", default=None, help="Filter integrations with updates available")
    mp_list.add_argument("--certified", action="store_true", default=None, help="Filter certified integrations")
    mp_list.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")

    mp_get = mp_sub.add_parser("get", help="Get full Marketplace Response Integration details, actions, managers, and changelogs")
    mp_get.add_argument("identifier", help="Integration identifier, resource name, or title (e.g. 'Wiz' or 'SentinelOneSingularityOperationsCenter')")

    mp_diff = mp_sub.add_parser("diff", help="Get commercial upgrade diff between installed and latest version")
    mp_diff.add_argument("identifier", help="Integration identifier or title (e.g. 'Wiz' or 'PubSub')")

    mp_affected = mp_sub.add_parser("affected", help="Get downstream environment instances and active playbooks affected by an integration")
    mp_affected.add_argument("identifier", help="Integration identifier or title (e.g. 'Wiz')")

    mp_install = mp_sub.add_parser("install", help="Install a Marketplace Response Integration into the tenant (creates no instances)")
    mp_install.add_argument("identifier", help="Exact integration identifier (e.g. 'GoogleCloudIAM')")
    mp_install.add_argument("--version", help="Version to install (default: latest)")
    mp_install.add_argument("--staging", action="store_true", default=False, help="Install as a staging integration")
    mp_install.add_argument("--override-mapping", action="store_true", default=False, help="Override the ontology mapping if the integration is already installed")


def run_playbook_cli(args):
    from secops_engine_sdk.engine import PlaybookType
    engine = make_engine()

    if args.playbook_action in ("search", "list"):
        query_text = getattr(args, "query", "") if args.playbook_action == "search" else ""
        category = getattr(args, "category", None)
        pt = getattr(args, "type", None)
        playbook_type = PlaybookType(pt) if pt else None
        is_enabled = getattr(args, "enabled", None)
        limit = getattr(args, "limit", 50)

        print(f"\n[CLI] Searching SOAR Playbooks (Query: '{query_text}', Category: '{category or 'ALL'}', Type: '{pt or 'ALL'}')...")
        batch = engine.search_playbooks(
            query=query_text or None,
            category=category,
            playbook_type=playbook_type,
            is_enabled=is_enabled,
            limit=limit,
        )

        print(f"\n=== PLAYBOOKS FOUND: {len(batch.results)} (Total matching: {batch.total_count}) ===")
        for idx, pb in enumerate(batch.results, 1):
            status_str = "[ENABLED]" if pb.is_enabled else "[DISABLED]"
            type_str = f"[{pb.playbook_type.value}]"
            print(f" {idx:2d}. {status_str:10s} {type_str:9s} ID: {pb.id:<6s} | {pb.name}")
            print(f"     Identifier: {pb.identifier}")
            print(f"     Category  : {pb.category_name:<20s} | Creator: {pb.creator_full_name}")
            if pb.environments:
                print(f"     Envs      : {', '.join(pb.environments)}")
            print()

    elif args.playbook_action == "get":
        print(f"\n[CLI] Fetching Playbook: {args.identifier}...")
        try:
            pb = engine.get_playbook(args.identifier)
            print(f"\n=======================================================")
            print(f" PLAYBOOK: {pb.name}")
            status_str = "ENABLED" if pb.is_enabled else "DISABLED"
            print(f" ID: {pb.id} | Identifier: {pb.identifier}")
            print(f" Status: {status_str} | Priority: {pb.priority} | Type: {pb.playbook_type.value}")
            print(f" Category: {pb.category_name} | Creator: {pb.creator}")
            if pb.description:
                print(f"\n Description:\n   {pb.description}")
            print(f"=======================================================")

            if pb.trigger:
                print(f"\n--- TRIGGER ({pb.trigger.trigger_type}) ---")
                print(f" Logical Operator: {pb.trigger.logical_operator}")
                for c_idx, c in enumerate(pb.trigger.conditions, 1):
                    print(f"   [{c_idx}] {c.match_type} -> '{c.value}'")

            print(f"\n--- EXECUTION STEPS / ACTIONS ({len(pb.steps)}) ---")
            for s_idx, s in enumerate(pb.steps, 1):
                auto_str = "AUTO" if s.is_automatic else "MANUAL"
                print(f" [{s_idx}] {s.instance_name} ({auto_str} | {s.step_type})")
                print(f"      Integration: {s.integration} | Action: {s.action_name}")
                if s.description:
                    print(f"      Description: {s.description}")
                if s.parameters:
                    print(f"      Parameters : {len(s.parameters)} param(s)")
                    for p in s.parameters[:5]:
                        val_display = p.value if p.value is not None else "<empty>"
                        if len(str(val_display)) > 60:
                            val_display = str(val_display)[:57] + "..."
                        mand_str = " *" if p.is_mandatory else ""
                        print(f"        - {p.name}{mand_str}: {val_display}")
                    if len(s.parameters) > 5:
                        print(f"        [... +{len(s.parameters) - 5} more parameters ...]")
                print()
        except Exception as e:
            print(f"Error fetching playbook: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.playbook_action == "categories":
        print(f"\n[CLI] Listing SOAR Playbook Categories...")
        cats = engine.list_playbook_categories()
        print(f"\n=== PLAYBOOK CATEGORIES ({len(cats)}) ===")
        for idx, c in enumerate(cats, 1):
            def_badge = " (DEFAULT)" if c.is_default else ""
            print(f" [{idx:2d}] ID: {c.id:<4s} | Name: {c.name}{def_badge} (Type: {c.category_type}, State: {c.category_state})")
        print()

    elif args.playbook_action == "audit":
        import json
        from secops_engine_sdk.runbooks.operations.soar_playbook_inventory import (
            generate_playbook_inventory_report,
            print_playbook_inventory_console,
        )

        pt = PlaybookType(args.type) if getattr(args, "type", None) else None
        is_enabled = None
        if getattr(args, "enabled", False):
            is_enabled = True
        elif getattr(args, "disabled", False):
            is_enabled = False

        limit = getattr(args, "limit", 500)
        category = getattr(args, "category", None)
        environment = getattr(args, "environment", None)

        print(f"\n[CLI] Running SOAR Playbook & Reusable Block Audit (limit={limit})...")
        report = generate_playbook_inventory_report(
            engine=engine,
            category=category,
            playbook_type=pt,
            environment=environment,
            is_enabled=is_enabled,
            limit=limit,
        )

        if getattr(args, "json", False):
            print(json.dumps(report, indent=2, default=str))
        else:
            print_playbook_inventory_console(report)

        if getattr(args, "out", None):
            with open(args.out, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2, default=str)
            print(f"[+] Playbook audit report written to: {args.out}")

    elif args.playbook_action == "audit-health":
        import json
        from secops_engine_sdk.runbooks.operations.soar_playbook_health import (
            generate_soar_playbook_health_report,
            print_soar_playbook_health_console,
        )

        days = getattr(args, "days", 7)
        scan_deep = not getattr(args, "no_deep_scan", False)
        fail_thresh = getattr(args, "fail_threshold", 15.0)
        slow_thresh = getattr(args, "slow_threshold", 3.0)

        if not getattr(args, "json", False):
            print(f"\n[CLI] Running SOAR Playbook Health Check (lookback={days}d, deep_scan={scan_deep})...")

        report = generate_soar_playbook_health_report(
            engine=engine,
            days=days,
            scan_deep=scan_deep,
            fail_threshold_pct=fail_thresh,
            slow_threshold_minutes=slow_thresh,
        )

        if getattr(args, "json", False):
            print(json.dumps(report, indent=2, default=str))
        else:
            print_soar_playbook_health_console(report)

        if getattr(args, "out", None):
            with open(args.out, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2, default=str)
            print(f"[+] SOAR Playbook health report written to: {args.out}")

    elif args.playbook_action == "attach":
        print(f"\n[CLI] Attaching playbook '{args.playbook}' to case {args.case}...")
        try:
            result = engine.attach_playbook_to_alert(
                case_id=args.case,
                alert_group_identifier=args.alert_group,
                alert_identifier=args.alert,
                playbook_name=args.playbook,
                playbook_identifier=args.identifier,
                run_automatic=not args.manual,
            )
            print(f"\n[✓] Playbook attached.")
            print(f"    Case      : {result.case_id}")
            print(f"    Alert     : {result.alert_identifier}")
            print(f"    Playbook  : {result.playbook_name}")
            print(f"    Automatic : {result.run_automatic}")
            print()
        except Exception as e:
            print(f"Error attaching playbook: {e}", file=sys.stderr)
            sys.exit(1)


def run_integration_cli(args):
    engine = make_engine()

    if args.integration_action in ("search", "list"):
        query_text = getattr(args, "query", "") if args.integration_action == "search" else ""
        env = getattr(args, "env", None)
        is_configured = getattr(args, "configured", None)
        is_certified = getattr(args, "certified", None)
        limit = getattr(args, "limit", 50)

        print(f"\n[CLI] Searching SOAR Integrations (Query: '{query_text}', Env: '{env or 'ALL'}', Configured: {is_configured}, Certified: {is_certified})...")
        batch = engine.search_integrations(
            query=query_text or None,
            environment=env,
            is_configured=is_configured,
            is_certified=is_certified,
            limit=limit,
        )

        print(f"\n=== INTEGRATIONS FOUND: {len(batch.results)} (Total matching: {batch.total_count}) ===")
        for idx, item in enumerate(batch.results, 1):
            cert_badge = "[CERTIFIED]" if item.certified else "[COMMUNITY]"
            cust_badge = "[CUSTOM]" if item.custom else ""
            print(f" {idx:2d}. {cert_badge:11s} {cust_badge:8s} {item.display_name} ({item.identifier}) v{item.version}")
            print(f"     Instances: {item.instances_count} configured instance(s) | Python: {item.python_version}")
            if item.description:
                desc_short = item.description[:100] + ("..." if len(item.description) > 100 else "")
                print(f"     Desc     : {desc_short}")
            print()

    elif args.integration_action == "get":
        print(f"\n[CLI] Fetching Integration: {args.identifier}...")
        try:
            detail = engine.get_integration(args.identifier)
            print(f"\n=======================================================")
            print(f" INTEGRATION: {detail.display_name} ({detail.identifier})")
            cert_str = "CERTIFIED" if detail.certified else "COMMUNITY / UNCERTIFIED"
            cust_str = "CUSTOM" if detail.custom else "STANDARD"
            print(f" Version: {detail.version} | Python: {detail.python_version} | Type: {detail.integration_type.value}")
            print(f" Status: {cert_str} | {cust_str}")
            if detail.documentation_uri:
                print(f" Documentation: {detail.documentation_uri}")
            if detail.categories:
                print(f" Categories   : {', '.join(detail.categories)}")
            if detail.description:
                print(f"\n Description:\n   {detail.description}")
            print(f"=======================================================")

            print(f"\n--- CONFIGURED INSTANCES ({len(detail.instances)}) ---")
            if not detail.instances:
                print("   (No instances deployed for this integration)")
            for idx, inst in enumerate(detail.instances, 1):
                conf_badge = "[CONFIGURED]" if inst.is_configured else "[UNCONFIGURED]"
                rem_badge = " (Remote Agent)" if inst.is_remote else ""
                sys_badge = " (System Default)" if inst.is_system_default else ""
                print(f" [{idx}] {conf_badge:14s} Env: {inst.environment:<20s} | Name: {inst.display_name}{rem_badge}{sys_badge}")
                print(f"      Identifier: {inst.identifier}")

            print(f"\n--- MATCHED REMOTE AGENTS ({len(detail.remote_agents)}) ---")
            for idx, a in enumerate(detail.remote_agents, 1):
                envs_str = ", ".join(a.environments) if a.environments else "ALL"
                print(f" [{idx}] ID: {a.id:<4s} | {a.display_name} (State: {a.agent_state})")
                print(f"      Supported Environments: {envs_str}")
            print()

        except Exception as e:
            print(f"Error fetching integration: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.integration_action == "instances":
        print(f"\n[CLI] Listing Configured Integration Instances (Integration: '{args.integration or 'ALL'}', Env: '{args.env or 'ALL'}')...")
        instances = engine.list_integration_instances(
            integration_id=args.integration,
            environment=args.env,
        )
        print(f"\n=== CONFIGURED INSTANCES ({len(instances)}) ===")
        for idx, inst in enumerate(instances, 1):
            conf_badge = "[CONFIGURED]" if inst.is_configured else "[UNCONFIGURED]"
            rem_badge = " [REMOTE]" if inst.is_remote else ""
            print(f" {idx:3d}. {conf_badge:14s} {inst.integration_identifier:<25s} | Env: {inst.environment:<20s} | {inst.display_name}{rem_badge}")
            print(f"      ID: {inst.identifier}")
        print()

    elif args.integration_action == "actions":
        batch = engine.list_integration_actions(
            integration_id=args.integration,
            custom=args.custom,
            enabled=True if args.enabled_only else None,
            display_name=args.name,
            filter=args.filter,
            order_by=args.order_by,
            runnable_only=args.runnable_only,
            environment=args.env,
            max_results=args.limit,
        )
        if args.json:
            import json
            from dataclasses import asdict

            rows = []
            for a in batch.actions:
                row = asdict(a)
                row.pop("raw", None)
                rows.append(row)
            print(json.dumps(rows, indent=2, default=str))
            return
        runnable = sum(1 for a in batch.actions if a.runnable)
        print(f"\n=== INTEGRATION ACTIONS ({len(batch.actions)}; runnable {runnable}"
              f"{' in ' + repr(args.env) if args.env else ''}) ===")
        for a in batch.actions:
            if a.runnable:
                badge = "[RUNNABLE]"
            elif not a.enabled:
                badge = "[DISABLED]"
            else:
                badge = "[NO INSTANCE]"
            envs = ", ".join(a.configured_environments or []) or "-"
            print(f" {badge:13s} {a.integration:<28s} | {a.display_name:<40s} | envs: {envs}")
        if batch.truncated:
            print(f"\n(More actions available; raise --limit above {args.limit}.)")
        print()

    elif args.integration_action == "agents":
        state_filter = "ACTIVE" if args.active_only else None
        print(f"\n[CLI] Listing Remote Execution Agents (State filter: '{state_filter or 'ALL'}')...")
        agents = engine.list_remote_agents(state_filter=state_filter)
        print(f"\n=== REMOTE EXECUTION AGENTS ({len(agents)}) ===")
        for idx, a in enumerate(agents, 1):
            state_badge = "[ACTIVE]" if a.is_active else f"[{a.agent_state}]"
            envs_str = ", ".join(a.environments) if a.environments else "ALL"
            print(f" [{idx}] {state_badge:10s} ID: {a.id:<4s} | {a.display_name} (Identifier: {a.identifier})")
            print(f"      Logging Level: {a.logging_level}")
            print(f"      Environments : {envs_str}")
            if a.installer_link:
                print(f"      Installer    : {a.installer_link[:70]}...")
            print()

    elif args.integration_action == "affected-items":
        print(f"\n[CLI] Inspecting Affected Items for Instance {args.instance} ({args.integration})...")
        try:
            affected = engine.get_integration_instance_affected_items(
                integration_id=args.integration,
                instance_id=args.instance,
            )
            print(f"\n=======================================================")
            print(f" INTEGRATION INSTANCE: {affected.instance_identifier} ({affected.integration_identifier})")
            print(f" Affected Playbooks: {len(affected.affected_playbooks)}")
            print(f"=======================================================")
            if affected.affected_playbooks:
                print("\n Downstream Playbooks Depending On This Instance:")
                for idx, pb_name in enumerate(affected.affected_playbooks, 1):
                    print(f"  [{idx}] {pb_name}")
            else:
                print("\n  [✓] No active playbooks depend on this instance.")
            print()
        except Exception as e:
            print(f"Error checking affected items: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.integration_action == "delete-instance":
        print(f"\n[CLI] Preparing deletion for Instance {args.instance} ({args.integration})...")
        try:
            affected = engine.get_integration_instance_affected_items(
                integration_id=args.integration,
                instance_id=args.instance,
            )
            if affected.has_affected_items:
                print(f"\n[WARNING] This instance is currently used by {len(affected.affected_playbooks)} active playbook(s):")
                for pb in affected.affected_playbooks:
                    print(f"  - {pb}")
                if not args.force:
                    print("\nDeletion aborted for safety. Re-run with --force to delete anyway.")
                    sys.exit(1)
                else:
                    print("\n--force flag supplied. Proceeding with deletion...")

            result = engine.delete_integration_instance(
                integration_id=args.integration,
                instance_id=args.instance,
                force=args.force,
            )
            print(f"\n[✓] {result.message}")
            print(f"    Integration: {result.integration_identifier}")
            print(f"    Instance   : {result.instance_identifier}")
            print(f"    Time       : {result.deleted_at.isoformat()}")
            print()
        except Exception as e:
            print(f"Error deleting integration instance: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.integration_action == "create-instance":
        print(f"\n[CLI] Creating instance '{args.name}' of {args.integration} in environment '{args.env}'...")
        try:
            result = engine.create_integration_instance(
                integration_id=args.integration,
                environment=args.env,
                display_name=args.name,
                description=args.description,
            )
            _print_integration_instance_write_result(result)
        except Exception as e:
            print(f"Error creating integration instance: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.integration_action == "update-instance":
        values = {}
        try:
            for pair in args.set_values:
                name, sep, value = pair.partition("=")
                if not sep or not name.strip():
                    raise ValueError(f"--set expects NAME=VALUE, got '{pair}'.")
                values[name.strip()] = value
            for pair in args.set_env_values:
                name, sep, env_var = pair.partition("=")
                if not sep or not name.strip() or not env_var.strip():
                    raise ValueError(f"--set-env expects NAME=ENV_VAR, got '{pair}'.")
                if env_var.strip() not in os.environ:
                    raise ValueError(f"Environment variable '{env_var.strip()}' is not set.")
                values[name.strip()] = os.environ[env_var.strip()]
            if not values:
                raise ValueError("Provide at least one --set or --set-env.")
        except ValueError as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)
        print(f"\n[CLI] Updating {len(values)} parameter(s) on instance {args.instance} ({args.integration})...")
        try:
            result = engine.update_integration_instance(
                integration_id=args.integration,
                instance_id=args.instance,
                parameter_values=values,
            )
            _print_integration_instance_write_result(result)
        except Exception as e:
            print(f"Error updating integration instance: {e}", file=sys.stderr)
            sys.exit(1)


def _print_integration_instance_write_result(result):
    """Prints an instance write result. Parameter values are never printed."""
    inst = result.instance
    print(f"\n[✓] Instance '{inst.display_name}' ({inst.integration_identifier})")
    print(f"    Identifier  : {inst.identifier}")
    print(f"    Environment : {inst.environment}")
    print(f"    Configured  : {inst.is_configured}")
    if result.updated_parameters:
        print(f"    Updated     : {', '.join(result.updated_parameters)}")
    unset = result.unset_mandatory_parameters
    if unset:
        print(f"    Mandatory parameters still unset: {', '.join(unset)}")
    print()


def run_job_cli(args):
    engine = make_engine()

    if args.job_action in ("search", "list"):
        query_text = getattr(args, "query", "") if args.job_action == "search" else ""
        integration = getattr(args, "integration", None)
        is_enabled = getattr(args, "enabled", None)
        limit = getattr(args, "limit", 50)

        print(f"\n[CLI] Searching SOAR Scheduled Jobs (Query: '{query_text}', Integration: '{integration or 'ALL'}', Enabled: {is_enabled})...")
        batch = engine.search_jobs(
            query=query_text or None,
            integration=integration,
            enabled=is_enabled,
            limit=limit,
        )

        print(f"\n=== SCHEDULED JOBS FOUND: {len(batch.results)} (Total matching: {batch.total_count}) ===")
        for idx, item in enumerate(batch.results, 1):
            en_badge = "[ENABLED]" if item.enabled else "[DISABLED]"
            cron_str = f"Cron: {item.cron_expression}" if item.cron_expression else (f"Interval: {item.interval}s" if item.interval else "Manual/Once")
            print(f" {idx:2d}. {en_badge:10s} {item.display_name} (ID: {item.id}, Integration: {item.integration})")
            print(f"     Schedule : {cron_str} | Deployed Instances: {item.instances_count}")
            if item.description:
                desc_short = item.description[:95] + ("..." if len(item.description) > 95 else "")
                print(f"     Desc     : {desc_short}")
            print()

    elif args.job_action == "get":
        print(f"\n[CLI] Fetching SOAR Job: Integration='{args.integration}', Job ID='{args.job_id}'...")
        try:
            detail = engine.get_job(integration=args.integration, job_id=args.job_id)
            j = detail.job
            en_str = "ENABLED" if j.enabled else "DISABLED"
            cron_str = j.cron_expression or (f"{j.interval}s" if j.interval else "None")
            print(f"\n=======================================================")
            print(f" JOB: {j.display_name} (ID: {j.id})")
            print(f" Integration : {j.integration} | Status: {en_str}")
            print(f" Schedule    : {cron_str} (Type: {j.recurring_type or 'N/A'}, Timeout: {j.timeout or 'N/A'})")
            if j.description:
                print(f"\n Description:\n   {j.description}")
            print(f"=======================================================")

            print(f"\n--- RUNTIME INSTANCES ({len(detail.instances)}) ---")
            if not detail.instances:
                print("   (No deployed instances found for this job)")
            for idx, inst in enumerate(detail.instances, 1):
                status_badge = f"[{inst.last_run_status}]"
                sched = inst.schedule_type or "N/A"
                print(f" [{idx}] {status_badge:11s} Instance ID: {inst.id:<4s} | Name: {inst.display_name} (Env: {inst.environment or 'Global'})")
                print(f"      Schedule Type: {sched} | Agent: {inst.remote_agent_id or 'Local/Cloud'}")
                if inst.last_run_time:
                    print(f"      Last Run Time: {inst.last_run_time}")

            print(f"\n--- RECENT EXECUTION RUNS ({len(detail.recent_logs)}) ---")
            for idx, lg in enumerate(detail.recent_logs, 1):
                print(f" [{idx}] Status: {lg.status:<8s} | Start: {lg.start_time} | End: {lg.end_time}")
                if lg.log_text:
                    preview = lg.log_text[:200].replace('\n', ' ')
                    print(f"      Log Preview: {preview}...")
            print()

        except Exception as e:
            print(f"Error fetching job: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.job_action == "instances":
        print(f"\n[CLI] Listing SOAR Job Instances (Integration: '{args.integration or 'ALL'}', Job ID: '{args.job_id or 'ALL'}')...")
        instances = engine.list_job_instances(
            integration=args.integration,
            job_id=args.job_id,
        )
        print(f"\n=== RUNTIME JOB INSTANCES ({len(instances)}) ===")
        for idx, inst in enumerate(instances, 1):
            status_badge = f"[{inst.last_run_status}]"
            print(f" {idx:2d}. {status_badge:11s} ID: {inst.id:<4s} | {inst.display_name} (Job: {inst.job_name}, Integration: {inst.integration})")
            print(f"     Environment: {inst.environment or 'Global'} | Schedule Type: {inst.schedule_type or 'N/A'}")
        print()

    elif args.job_action == "logs":
        print(f"\n[CLI] Fetching Execution History for Job Instance ID: {args.instance_id}...")
        try:
            logs = engine.get_job_instance_logs(
                job_instance_id=args.instance_id,
                limit=args.limit,
            )
            print(f"\n=== EXECUTION RUNS ({len(logs)}) ===")
            for idx, lg in enumerate(logs, 1):
                print(f" [{idx:2d}] Run Status: {lg.status:<8s} | Start: {lg.start_time} | End: {lg.end_time}")
                if lg.log_text:
                    print(f"      Log Text:\n{lg.log_text[:300]}\n")
            print()
        except Exception as e:
            print(f"Error fetching job instance logs: {e}", file=sys.stderr)
            sys.exit(1)


def run_marketplace_cli(args):
    """Handler for Content Hub Marketplace Response Integrations commands."""
    engine = make_engine()

    if args.mp_action in ["list", "search"]:
        kw = args.query if hasattr(args, "query") and args.query else None
        cat = args.category if hasattr(args, "category") and args.category else None
        installed = args.installed if hasattr(args, "installed") else None
        updates = args.updates if hasattr(args, "updates") else None
        certified = args.certified if hasattr(args, "certified") else None
        limit = args.limit if hasattr(args, "limit") else 50

        print(f"\n[CLI] Querying Marketplace Response Integrations (Query='{kw or ''}', Category='{cat or 'ALL'}', Installed={installed}, Updates={updates})...")

        try:
            batch = engine.search_marketplace_integrations(
                query=kw,
                category=cat,
                installed=installed,
                update_available=updates,
                certified=certified,
                limit=limit,
            )

            print(f"\n=== MARKETPLACE RESPONSE INTEGRATIONS (Showing {len(batch.results)} of {batch.total_count} matching | Installed: {batch.installed_count} | Updates Available: {batch.updates_count}) ===")
            print(f"{'#':<3s} {'IDENTIFIER':<32s} {'TITLE':<36s} {'VER':<7s} {'INSTALLED':<11s} {'UPDATE':<14s} {'CATEGORIES'}")
            print("-" * 135)

            for idx, item in enumerate(batch.results, 1):
                inst_str = f"v{item.installed_version}" if item.installed else "NO"
                upd_str = "UPDATE READY" if item.update_available else "-"
                cats_str = ", ".join(item.categories[:3]) if item.categories else "None"
                print(f"{idx:<3d} {item.identifier[:31]:<32s} {item.title[:35]:<36s} {item.version:<7s} {inst_str:<11s} {upd_str:<14s} {cats_str}")

            print()

        except Exception as e:
            print(f"Error querying marketplace integrations: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.mp_action == "get":
        ident = args.identifier
        print(f"\n[CLI] Deep-inspecting Marketplace Response Integration: '{ident}'...")

        try:
            detail = engine.get_marketplace_integration(ident)
            integ = detail.integration

            print("\n=== INTEGRATION METADATA ===")
            print(f" Identifier        : {integ.identifier}")
            print(f" Title             : {integ.title}")
            print(f" Latest Version    : {integ.version}")
            print(f" Installed Version : {integ.installed_version} (Installed: {integ.installed})")
            print(f" Update Available  : {integ.update_available}")
            print(f" Categories        : {', '.join(integ.categories)}")
            print(f" Python Runtime    : {integ.python_version}")
            print(f" Certified / Custom: {integ.certified} / {integ.custom}")
            if integ.documentation_uri:
                print(f" Documentation     : {integ.documentation_uri}")
            print(f" Resource Name     : {integ.resource_name}")

            print("\n--- Description ---")
            print(integ.description)

            print(f"\n=== BUNDLED ACTIONS ({len(detail.actions)}) ===")
            if detail.actions:
                for a in detail.actions:
                    print(f"  • {a}")
            else:
                print("  (No discrete actions defined)")

            print(f"\n=== CONNECTORS ({len(detail.connectors)}) ===")
            if detail.connectors:
                for c in detail.connectors:
                    print(f"  • {c}")
            else:
                print("  (No connectors defined)")

            print(f"\n=== SCHEDULED JOBS ({len(detail.jobs)}) ===")
            if detail.jobs:
                for j in detail.jobs:
                    print(f"  • {j}")
            else:
                print("  (No jobs defined)")

            print(f"\n=== MANAGER MODULES ({len(detail.managers)}) ===")
            if detail.managers:
                for m in detail.managers:
                    print(f"  • {m}")
            else:
                print("  (No manager modules defined)")

            print(f"\n=== RELEASE NOTES & CHANGELOGS ({len(detail.release_notes)}) ===")
            if detail.release_notes:
                for rn in detail.release_notes:
                    print(f"\n Version {rn.version} (Published: {rn.publish_time}):")
                    for cl in rn.changelog_items:
                        print(f"   - {cl}")
            else:
                print("  (No release notes available)")

            print()

        except Exception as e:
            print(f"Error inspecting marketplace integration: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.mp_action == "diff":
        ident = args.identifier
        print(f"\n[CLI] Querying Commercial Upgrade Diff for: '{ident}'...")

        try:
            diff = engine.get_marketplace_integration_diff(ident)

            print("\n=== COMMERCIAL UPGRADE DIFF ===")
            print(f" Integration Identifier : {diff.integration_identifier}")
            print(f" Target Version         : {diff.version}")
            print(f" Target Python Runtime  : {diff.python_version}")
            print(f" Mapping Rules Exist    : {diff.mapping_rules_exist}")

            print(f"\n Target Actions ({len(diff.actions)}):")
            for a in diff.actions:
                print(f"   • {a}")

            print(f"\n Target Managers ({len(diff.managers)}):")
            for m in diff.managers:
                print(f"   • {m}")

            diff_dict = diff.diff
            print("\n--- Overrides & Change Manifest ---")
            if diff_dict:
                for category, details in diff_dict.items():
                    if details and isinstance(details, dict):
                        for change_type, items_list in details.items():
                            print(f"  [{category.upper()}] {change_type.upper()}:")
                            for it in items_list:
                                if isinstance(it, dict):
                                    print(f"    - {it.get('displayName', it)}")
                                else:
                                    print(f"    - {it}")
                    elif details and isinstance(details, list):
                        print(f"  [{category.upper()}]:")
                        for it in details:
                            print(f"    - {it}")
            else:
                print("  (No breaking structural overrides detected)")

            print()

        except Exception as e:
            print(f"Error fetching commercial diff: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.mp_action == "affected":
        ident = args.identifier
        print(f"\n[CLI] Querying Downstream Affected Items for: '{ident}'...")

        try:
            affected = engine.get_marketplace_integration_affected_items(ident)

            print(f"\n=== DOWNSTREAM IMPACT ANALYSIS: '{affected.integration_identifier}' ===")
            print(f" Affected Integration Instances : {len(affected.affected_instances)}")
            print(f" Affected Active Playbooks      : {len(affected.affected_playbooks)}")

            print("\n--- Configured Instances ---")
            if affected.affected_instances:
                for inst in affected.affected_instances:
                    print(f"  • {inst.display_name} (Environment: {inst.environment})")
            else:
                print("  (No configured instances in tenant)")

            print("\n--- Active Playbooks ---")
            if affected.affected_playbooks:
                for pb in affected.affected_playbooks:
                    envs = ", ".join(pb.environments) if pb.environments else "Global"
                    print(f"  • {pb.display_name} (Environments: {envs})")
            else:
                print("  (No active playbooks referencing this integration)")

            print()

        except Exception as e:
            print(f"Error fetching affected items: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.mp_action == "install":
        print(f"\n[CLI] Installing Marketplace Response Integration '{args.identifier}'...")
        try:
            result = engine.install_marketplace_integration(
                identifier=args.identifier,
                version=args.version,
                staging=args.staging,
                override_mapping=args.override_mapping,
            )
            print(f"\n[✓] Installed {result.identifier} version {result.version or 'unknown'}"
                  f"{' (staging)' if result.staging else ''}.")
            print("    No integration instance was created. Use 'secops integration create-instance' next.")
            print()
        except Exception as e:
            print(f"Error installing marketplace integration: {e}", file=sys.stderr)
            sys.exit(1)
