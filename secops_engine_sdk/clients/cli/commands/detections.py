"""CLI commands: Detection rules, curated detections, content packs, detection tuning."""

import json
import sys
from datetime import datetime, timedelta, timezone




from secops_engine_sdk.clients.cli._common import make_engine


def add_pack_parser(subparsers):
    # Content Pack command
    pack_parser = subparsers.add_parser("pack", help="Search Content Hub Marketplace packs, categories, and bundled playbooks/rulesets")
    pack_sub = pack_parser.add_subparsers(dest="pack_action", required=True)

    pack_search = pack_sub.add_parser("search", help="Search and filter Marketplace Content Packs")
    pack_search.add_argument("query", nargs="?", default="", help="Keyword query (matches title, description, categories, uploader)")
    pack_search.add_argument("--category", "-c", help="Filter by category (e.g. 'Threat Intelligence', 'Cloud')")
    pack_search.add_argument("--type", "-t", help="Filter by type (e.g. ONBOARDING, PRODUCT, EXTERNAL)")
    pack_search.add_argument("--deployed", action="store_true", default=None, help="Filter only installed/deployed packs")
    pack_search.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")

    pack_list = pack_sub.add_parser("list", help="List all Marketplace Content Packs")
    pack_list.add_argument("--category", "-c", help="Filter by category")
    pack_list.add_argument("--type", "-t", help="Filter by type")
    pack_list.add_argument("--deployed", action="store_true", default=None, help="Filter only installed/deployed packs")
    pack_list.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")

    pack_get = pack_sub.add_parser("get", help="Get full Content Pack details and bundled components")
    pack_get.add_argument("identifier", help="Content Pack UUID identifier, resource name, or title")

    pack_cats = pack_sub.add_parser("categories", help="List all Content Hub categories with pack counts")


def add_curated_parser(subparsers):
    # Curated Detections command
    curated_parser = subparsers.add_parser("curated", help="Explore Google SecOps Curated Rule Sets, MITRE mappings, YARA-L logic, and detection telemetry")
    curated_sub = curated_parser.add_subparsers(dest="curated_action", required=True)

    cur_search = curated_sub.add_parser("rulesets", help="Search and filter Curated Rule Sets")
    cur_search.add_argument("query", nargs="?", default="", help="Keyword query (matches title, description, category, authors)")
    cur_search.add_argument("--category", "-c", help="Filter by category name or ID (e.g. 'Cloud Threats')")
    cur_search.add_argument("--tactic", help="Filter by MITRE ATT&CK tactic (e.g. 'TA0005' or 'Stealth')")
    cur_search.add_argument("--technique", help="Filter by MITRE ATT&CK technique (e.g. 'T1562')")
    cur_search.add_argument("--log-source", "-l", help="Filter by log source (e.g. 'Azure Activity')")
    cur_search.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")

    cur_get = curated_sub.add_parser("get", help="Deep-inspect a Curated Rule Set, its deployments, and member rules")
    cur_get.add_argument("identifier", help="Curated Rule Set UUID, resource name, or title")
    cur_get.add_argument("--no-rules", action="store_true", help="Skip the slow member-rule catalog scan")

    cur_deps = curated_sub.add_parser("deployments", help="List every Curated Rule Set BROAD/PRECISE deployment (enabled, alerting) in one bulk call")
    cur_deps.add_argument("--no-names", action="store_true", help="Skip the rule set display-name join")
    cur_deps.add_argument("--json", action="store_true", help="Output raw JSON")

    cur_rule = curated_sub.add_parser("rule", help="Inspect a Curated Rule and extract its executable YARA-L logic")
    cur_rule.add_argument("rule_id", help="Curated Rule ID (e.g. 'ur_025628f0-af2d-4a52-b899-4de31928edfc') or title")

    cur_metrics = curated_sub.add_parser("metrics", help="Show tenant-wide rule quotas and top firing Curated Rule Sets")
    cur_metrics.add_argument("--days", type=int, default=7, help="Time window in days (default: 7)")

    cur_set = curated_sub.add_parser("set-deployment", help="Enable/disable a Curated Rule Set deployment and toggle alerting")
    cur_set.add_argument("identifier", help="Curated Rule Set UUID, resource name, or title")
    cur_set.add_argument("--precision", choices=["PRECISE", "BROAD", "precise", "broad"], default="PRECISE", help="Precision profile (default: PRECISE)")
    cur_set_state = cur_set.add_mutually_exclusive_group()
    cur_set_state.add_argument("--enabled", dest="enabled", action="store_true", default=None, help="Enable deployment")
    cur_set_state.add_argument("--disabled", dest="enabled", action="store_false", default=None, help="Disable deployment")
    cur_set_alert = cur_set.add_mutually_exclusive_group()
    cur_set_alert.add_argument("--alerting", dest="alerting", action="store_true", default=None, help="Enable alerting")
    cur_set_alert.add_argument("--no-alerting", dest="alerting", action="store_false", default=None, help="Disable alerting (silent detection)")
    cur_set.add_argument("--no-sync-rules", dest="sync_rules", action="store_false", default=True, help="Do not cascade status to individual rules")

    cur_audit = curated_sub.add_parser("audit", help="Run comprehensive Curated Detections Health Check & Operational Audit")
    cur_audit.add_argument("--days", type=int, default=7, help="Evaluation timeframe in days (default: 7)")
    cur_audit.add_argument("--out", help="Optional output filepath to save JSON report")
    cur_audit.add_argument("--json", action="store_true", help="Output raw JSON instead of text tables")


def add_detection_parser(subparsers):
    # Detection Tuning & Findings Refinements command
    detection_parser = subparsers.add_parser("detection", help="Analyze detection noise, profile entity cardinality, and deploy findings refinements")
    detection_sub = detection_parser.add_subparsers(dest="detection_action", required=True)

    det_top = detection_sub.add_parser("baseline", help="Rank top noisy detection rules across tenant")
    det_top.add_argument("--days", type=int, default=7, help="Lookback window in days (default: 7)")
    det_top.add_argument("--alert-state", default="ALL", choices=["ALL", "ALERTING", "NOT_ALERTING"], help="Filter by alert state (default: ALL)")
    det_top.add_argument("--limit", type=int, default=20, help="Max rules to return (default: 20)")
    det_top.add_argument("--json", action="store_true", help="Output raw JSON")

    det_card = detection_sub.add_parser("cardinality", help="Profile entity subfield distributions for a detection rule")
    det_card.add_argument("rule_id", help="Rule ID (e.g. ur_... or ru_...)")
    det_card.add_argument("--dimension", "-d", choices=["all", "ips", "hostnames", "users", "processes", "dns"], default="all", help="Target entity dimension (default: all)")
    det_card.add_argument("--days", type=int, default=14, help="Lookback window in days (default: 14)")
    det_card.add_argument("--limit", type=int, default=10, help="Max values per dimension (default: 10)")
    det_card.add_argument("--json", action="store_true", help="Output raw JSON")

    det_cases = detection_sub.add_parser("cases", help="Cross-reference historical SOAR cases linked to a detection rule")
    det_cases.add_argument("rule_id", help="Rule ID (e.g. ur_... or ru_...)")
    det_cases.add_argument("--days", type=int, default=90, help="Lookback window in days (default: 90)")
    det_cases.add_argument("--limit", type=int, default=20, help="Max cases to return (default: 20)")
    det_cases.add_argument("--json", action="store_true", help="Output raw JSON")

    det_test = detection_sub.add_parser("test-refinement", help="Dry-run simulate exclusion query against historical detections")
    det_test.add_argument("rule_id", help="Curated Rule ID (ur_...)")
    det_test.add_argument("--query", "-q", required=True, help="UDM exclusion query (e.g. '(principal.ip = /213.209.159.175/)')")
    det_test.add_argument("--days", type=int, default=14, help="Lookback window in days (default: 14)")
    det_test.add_argument("--json", action="store_true", help="Output raw JSON")

    det_list = detection_sub.add_parser("list-refinements", help="List active UDM findings refinements and exclusions")
    det_list.add_argument("--limit", type=int, default=100, help="Results limit (default: 100)")
    det_list.add_argument("--json", action="store_true", help="Output raw JSON")

    det_create = detection_sub.add_parser("create-refinement", help="Create a new UDM findings refinement exclusion")
    det_create.add_argument("--name", required=True, help="Display name for the refinement")
    det_create.add_argument("--query", "-q", required=True, help="UDM exclusion query")
    det_create.add_argument("--rule-id", help="Optional curated rule ID to scope the refinement")
    det_create.add_argument("--json", action="store_true", help="Output raw JSON")

    det_del = detection_sub.add_parser("delete-refinement", help="Delete an active UDM findings refinement exclusion")
    det_del.add_argument("refinement_id", help="Refinement UUID or resource name")

    det_tune = detection_sub.add_parser("tune", help="Autonomous end-to-end detection diagnosis and tuning")
    det_tune.add_argument("rule_id", help="Rule ID (e.g. ur_... or ru_...)")
    det_tune.add_argument("--days", type=int, default=7, help="Lookback window in days (default: 7)")
    det_tune.add_argument("--json", action="store_true", help="Output raw JSON")

    det_samples = detection_sub.add_parser("samples", help="Sample correlated detection events (user + cmd + host + IP)")
    det_samples.add_argument("rule_id", help="Rule ID (e.g. ur_... or ru_...)")
    det_samples.add_argument("--days", type=int, default=14, help="Lookback window in days (default: 14)")
    det_samples.add_argument("--limit", type=int, default=10, help="Max samples (default: 10)")
    det_samples.add_argument("--json", action="store_true", help="Output raw JSON")

    det_synth = detection_sub.add_parser("synthesize-tuning", help="Synthesize safe multi-factor exclusions and quantitative projections")
    det_synth.add_argument("rule_id", help="Rule ID (e.g. ur_... or ru_...)")
    det_synth.add_argument("--days", type=int, default=14, help="Lookback window in days (default: 14)")
    det_synth.add_argument("--dominance", type=float, default=0.20, help="Dominance threshold for diversity check (default: 0.20)")
    det_synth.add_argument("--json", action="store_true", help="Output raw JSON")


def add_rule_parser(subparsers):
    # Chronicle SIEM Detection Rules command
    rule_parser = subparsers.add_parser("rule", help="Manage custom Chronicle SIEM YARA-L detection rules")
    rule_sub = rule_parser.add_subparsers(dest="rule_action", required=True)

    rule_list = rule_sub.add_parser("list", help="List custom detection rules")
    rule_list.add_argument("--filter", "-f", help="Filter expression (e.g. 'display_name:\"my_rule\"')")
    rule_list.add_argument("--view", choices=["BASIC", "FULL"], default="BASIC", help="Rule view (default: BASIC)")
    rule_list.add_argument("--limit", type=int, default=100, help="Results limit (default: 100)")
    rule_list.add_argument("--all", action="store_true", help="Follow nextPageToken and list every rule (--limit is then the page size)")
    rule_list.add_argument("--json", action="store_true", help="Output raw JSON")

    rule_get = rule_sub.add_parser("get", help="Get detection rule details and YARA-L logic")
    rule_get.add_argument("rule", help="Rule ID (ru_...) or resource name")
    rule_get.add_argument("--view", choices=["BASIC", "FULL"], default="FULL", help="Rule view (default: FULL)")
    rule_get.add_argument("--json", action="store_true", help="Output raw JSON")

    rule_verify = rule_sub.add_parser("verify", help="Validate YARA-L 2.0 rule syntax against the Chronicle compiler")
    rule_verify.add_argument("rule_input", help="File path (.yaral / .yara) or raw YARA-L rule text string")
    rule_verify.add_argument("--json", action="store_true", help="Output raw JSON")

    rule_create = rule_sub.add_parser("create", help="Create a new custom detection rule")
    rule_create.add_argument("rule_input", help="File path (.yaral / .yara) or raw YARA-L rule text string")
    rule_create.add_argument("--json", action="store_true", help="Output raw JSON")

    rule_patch = rule_sub.add_parser("patch", help="Update the YARA-L logic of an existing detection rule")
    rule_patch.add_argument("rule", help="Rule ID (ru_...) or resource name")
    rule_patch.add_argument("rule_input", help="File path (.yaral / .yara) or raw YARA-L rule text string")
    rule_patch.add_argument("--json", action="store_true", help="Output raw JSON")

    rule_delete = rule_sub.add_parser("delete", help="Delete a custom detection rule")
    rule_delete.add_argument("rule", help="Rule ID (ru_...) or resource name to delete")

    rule_revisions = rule_sub.add_parser("revisions", help="List version history and past revisions of a rule")
    rule_revisions.add_argument("rule", help="Rule ID (ru_...) or resource name")
    rule_revisions.add_argument("--limit", type=int, default=100, help="Results limit (default: 100)")
    rule_revisions.add_argument("--json", action="store_true", help="Output raw JSON")

    rule_dep = rule_sub.add_parser("deployment", help="Get rule deployment, schedule, and alerting status")
    rule_dep.add_argument("rule", help="Rule ID (ru_...) or resource name")
    rule_dep.add_argument("--json", action="store_true", help="Output raw JSON")

    rule_set_dep = rule_sub.add_parser("set-deployment", help="Update rule deployment configuration")
    rule_set_dep.add_argument("rule", help="Rule ID (ru_...) or resource name")
    rule_set_dep.add_argument("--enabled", action="store_true", help="Enable rule execution")
    rule_set_dep.add_argument("--disabled", action="store_true", help="Disable rule execution")
    rule_set_dep.add_argument("--alerting", action="store_true", help="Enable alerting for rule detections")
    rule_set_dep.add_argument("--no-alerting", action="store_true", help="Disable alerting for rule detections")
    rule_set_dep.add_argument("--frequency", choices=["LIVE", "HOURLY", "DAILY"], help="Execution run frequency")
    rule_set_dep.add_argument("--json", action="store_true", help="Output raw JSON")

    rule_errors = rule_sub.add_parser("errors", help="List runtime / execution errors across detection rules")
    rule_errors.add_argument("--rule", "-r", help="Optional Rule ID to filter errors by")
    rule_errors.add_argument("--limit", type=int, default=100, help="Results limit (default: 100)")
    rule_errors.add_argument("--all", action="store_true", help="Follow nextPageToken and list every error (--limit is then the page size)")
    rule_errors.add_argument("--since-days", type=int, help="Only errors whose timeRange.endTime is within N days (implies --all)")
    rule_errors.add_argument("--json", action="store_true", help="Output raw JSON")

    rule_dets = rule_sub.add_parser("detections", help="List detection records of a custom rule")
    rule_dets.add_argument("rule_id", help="ru_<uuid>, ru_<uuid>@v_<s>_<ns> (one version) or ru_<uuid>@- (all versions)")
    rule_dets.add_argument("--start", help="Window start (RFC 3339)")
    rule_dets.add_argument("--end", help="Window end (RFC 3339)")
    rule_dets.add_argument("--basis", choices=["DETECTION_TIME", "CREATED_TIME"],
                           help="Time basis for --start/--end (default: DETECTION_TIME)")
    state = rule_dets.add_mutually_exclusive_group()
    state.add_argument("--alerting", action="store_const", const="ALERTING", dest="alert_state",
                       help="Only alerting detections")
    state.add_argument("--not-alerting", action="store_const", const="NOT_ALERTING", dest="alert_state",
                       help="Only non-alerting detections")
    rule_dets.add_argument("--limit", type=int, default=100, help="Maximum detections returned (default: 100)")
    rule_dets.add_argument("--events", action="store_true", help="Include UDM event references (large)")
    rule_dets.add_argument("--json", action="store_true", help="Output raw JSON")

    rule_series = rule_sub.add_parser("series", help="Per-rule detection counts bucketed by hour or day (one dashboard query)")
    rule_series.add_argument("--hours", type=int, default=24, help="Lookback window in hours (default: 24)")
    rule_series.add_argument("--bucket", choices=["hour", "day"], default="hour", help="Bucket size, UTC (default: hour)")
    rule_series.add_argument("--rule", "-r", action="append", help="Rule ID to keep (repeatable)")
    rule_series.add_argument("--json", action="store_true", help="Output raw JSON")

    rule_envs = rule_sub.add_parser("environments", help="Rule -> SOAR environment join: distinct cases per (rule, case.environment)")
    rule_envs.add_argument("--days", type=int, default=30, help="Lookback window in days (default: 30)")
    rule_envs.add_argument("--json", action="store_true", help="Output raw JSON")

    rule_audit = rule_sub.add_parser("audit", help="Unified detection repository health audit across customer & curated rules")
    rule_audit.add_argument("--no-curated", action="store_true", help="Exclude Google Curated rules from audit")
    rule_audit.add_argument("--no-sync", action="store_true", help="Skip embedding synchronization before audit")
    rule_audit.add_argument("--no-conflict-scan", action="store_true", help="Skip cross-rule conflict and shadowing scan")
    rule_audit.add_argument("--lookback-days", type=int, default=90, help="Telemetry lookback window in days (default: 90)")
    rule_audit.add_argument("--limit", type=int, default=1000, help="Results limit (default: 1000)")
    rule_audit.add_argument("--out", "-o", help="Optional path to output JSON report file")
    rule_audit.add_argument("--json", action="store_true", help="Output raw JSON")

    rule_conflict = rule_sub.add_parser("conflict-audit", help="Audit detection rule for semantic overlaps, contradictions, redundancies, and compute COS")
    rule_conflict.add_argument("rule", help="Rule ID (ru_...) or resource name")
    rule_conflict.add_argument("--limit", type=int, default=6, help="Max similar candidate rules to compare (default: 6)")
    rule_conflict.add_argument("--json", action="store_true", help="Output raw JSON")

    rule_conflict_batch = rule_sub.add_parser("conflict-batch", help="Batch discover rule conflicts across tenant rules")
    rule_conflict_batch.add_argument("--limit", type=int, default=50, help="Max rules to scan (default: 50)")
    rule_conflict_batch.add_argument("--min-cos", type=float, default=45.0, help="Minimum COS score to flag (default: 45.0)")
    rule_conflict_batch.add_argument("--json", action="store_true", help="Output raw JSON")

    rule_similarity = rule_sub.add_parser("similarity", help="Search semantically similar rules via vector embeddings")
    rule_similarity.add_argument("rule", help="Rule ID (ru_...) or resource name")
    rule_similarity.add_argument("--limit", type=int, default=6, help="Results limit (default: 6)")
    rule_similarity.add_argument("--json", action="store_true", help="Output raw JSON")

    rule_sync_emb = rule_sub.add_parser("sync-embeddings", help="Batch compute and synchronize vector embeddings for active rules")
    rule_sync_emb.add_argument("--batch-size", type=int, default=50, help="Batch chunk size (default: 50)")
    rule_sync_emb.add_argument("--force", action="store_true", help="Force refresh existing embeddings")
    rule_sync_emb.add_argument("--json", action="store_true", help="Output raw JSON")


def run_content_pack_cli(args):
    engine = make_engine()

    if args.pack_action in ("search", "list"):
        query_text = getattr(args, "query", "") if args.pack_action == "search" else ""
        category = getattr(args, "category", None)
        pack_type = getattr(args, "type", None)
        deployed = getattr(args, "deployed", None)
        limit = getattr(args, "limit", 50)

        print(f"\n[CLI] Searching Content Hub Marketplace Packs (Query: '{query_text}', Category: '{category or 'ALL'}', Type: '{pack_type or 'ALL'}', Deployed: {deployed})...")
        batch = engine.search_content_packs(
            query=query_text or None,
            category=category,
            pack_type=pack_type,
            deployed=deployed,
            limit=limit,
        )

        print(f"\n=== CONTENT PACKS FOUND: {len(batch.results)} (Total matching: {batch.total_count}) ===")
        for idx, item in enumerate(batch.results, 1):
            dep_badge = "[DEPLOYED]" if item.deployed else "[NOT DEPLOYED]"
            cats_str = ", ".join(item.categories) if item.categories else "General"
            bundle_str = (
                f"{item.playbooks_count} Playbook(s), "
                f"{item.integrations_count} Integration(s), "
                f"{item.dashboards_count} Dashboard(s), "
                f"{item.rulesets_count} RuleSet(s), "
                f"{item.queries_count} Query(s)"
            )
            print(f" {idx:2d}. [{item.pack_type}] {item.title} (ID: {item.id})")
            print(f"     Status   : {dep_badge} | Categories: {cats_str} | Uploader: {item.uploader or 'Google Cloud Security'}")
            print(f"     Bundled  : {bundle_str}")
            if item.description:
                desc_clean = item.description.replace("<p>", "").replace("</p>", "").replace("\n", " ").strip()
                desc_short = desc_clean[:95] + ("..." if len(desc_clean) > 95 else "")
                print(f"     Desc     : {desc_short}")
            print()

    elif args.pack_action == "get":
        print(f"\n[CLI] Fetching Content Pack details for: '{args.identifier}'...")
        try:
            detail = engine.get_content_pack(args.identifier)
            p = detail.pack
            dep_badge = "DEPLOYED (INSTALLED)" if p.deployed else "NOT DEPLOYED (AVAILABLE)"
            cats_str = ", ".join(p.categories) if p.categories else "None"
            print(f"\n=======================================================")
            print(f" CONTENT PACK: {p.title}")
            print(f" Identifier   : {p.identifier}")
            print(f" Type         : {p.pack_type} | Status: {dep_badge}")
            print(f" Categories   : {cats_str}")
            print(f" Uploader     : {p.uploader or 'Google Cloud Security'} | Community: {p.community}")
            if p.description:
                desc_clean = p.description.replace("<p>", "").replace("</p>", "").replace("<br>", "\n").strip()
                print(f"\n Description:\n   {desc_clean[:350]}...")
            print(f"=======================================================")

            if detail.playbooks:
                print(f"\n--- BUNDLED PLAYBOOKS ({len(detail.playbooks)}) ---")
                for idx, pb in enumerate(detail.playbooks, 1):
                    print(f" [{idx}] {pb.title} (ID: {pb.id})")

            if detail.integrations:
                print(f"\n--- BUNDLED INTEGRATIONS ({len(detail.integrations)}) ---")
                for idx, it in enumerate(detail.integrations, 1):
                    print(f" [{idx}] {it.title} (ID: {it.id})")

            if detail.dashboards:
                print(f"\n--- BUNDLED DASHBOARDS ({len(detail.dashboards)}) ---")
                for idx, db in enumerate(detail.dashboards, 1):
                    print(f" [{idx}] {db.title} (ID: {db.id})")

            if detail.rulesets:
                print(f"\n--- BUNDLED CURATED RULESETS ({len(detail.rulesets)}) ---")
                for idx, rs in enumerate(detail.rulesets, 1):
                    print(f" [{idx}] {rs.title} (ID: {rs.id})")

            if detail.queries:
                print(f"\n--- BUNDLED SEARCH QUERIES ({len(detail.queries)}) ---")
                for idx, sq in enumerate(detail.queries, 1):
                    print(f" [{idx}] {sq.title} (ID: {sq.id})")

            if detail.rules:
                print(f"\n--- BUNDLED DETECTION RULES ({len(detail.rules)}) ---")
                for idx, dr in enumerate(detail.rules, 1):
                    print(f" [{idx}] {dr.title} (ID: {dr.id})")

            if detail.pre_guidance:
                print(f"\n--- PRE-INSTALLATION GUIDANCE ---\n{detail.pre_guidance}\n")
            if detail.post_guidance:
                print(f"\n--- POST-INSTALLATION GUIDANCE ---\n{detail.post_guidance}\n")
            print()

        except Exception as e:
            print(f"Error fetching content pack: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.pack_action == "categories":
        print(f"\n[CLI] Discovering Content Hub Category Taxonomy...")
        cats = engine.list_content_pack_categories()
        print(f"\n=== CONTENT HUB CATEGORIES ({len(cats)}) ===")
        for idx, c in enumerate(cats, 1):
            print(f" {idx:2d}. {c['category']:<30s} : {c['pack_count']:2d} pack(s)")
        print()


def run_curated_cli(args):
    """Executes Curated Detections subcommands."""
    engine = make_engine()

    if args.curated_action == "rulesets":
        print(f"\n[CLI] Searching Google SecOps Curated Rule Sets...")
        batch = engine.search_curated_rulesets(
            query=args.query if args.query else None,
            category=args.category,
            mitre_tactic=args.tactic,
            mitre_technique=args.technique,
            log_source=args.log_source,
            limit=args.limit,
        )

        print(f"\n=== CURATED RULE SETS (Found {batch.total_count}, Showing {len(batch.results)}) ===")
        for idx, rs in enumerate(batch.results, 1):
            tactics_str = ", ".join([f"{t.id} ({t.display_name})" for t in rs.tactics]) if rs.tactics else "None"
            techniques_str = ", ".join([f"{t.id} ({t.display_name})" for t in rs.techniques[:3]]) if rs.techniques else "None"
            if len(rs.techniques) > 3:
                techniques_str += f" (+{len(rs.techniques) - 3} more)"
            logs_str = ", ".join(rs.log_sources) if rs.log_sources else "N/A"
            authors_str = ", ".join(rs.authors) if rs.authors else "Google Cloud Security"

            print(f"\n [{idx:2d}] {rs.title}")
            print(f"     ID       : {rs.id}")
            print(f"     Category : {rs.category_name or rs.category_id or 'N/A'}")
            print(f"     Logs     : {logs_str}")
            print(f"     MITRE TA : {tactics_str}")
            print(f"     MITRE T  : {techniques_str}")
            print(f"     Authors  : {authors_str} | Quota: {rs.quota_size}")
            if rs.description:
                desc_clean = rs.description.replace("\n", " ").strip()
                desc_short = desc_clean[:110] + ("..." if len(desc_clean) > 110 else "")
                print(f"     Desc     : {desc_short}")
        print()

    elif args.curated_action == "get":
        print(f"\n[CLI] Deep-inspecting Curated Rule Set: '{args.identifier}'...")
        try:
            detail = engine.get_curated_ruleset(args.identifier, include_rules=not getattr(args, "no_rules", False))
            for err in detail.errors:
                print(f"  [!] partial read failure: {err}")
            rs = detail.rule_set
            tactics_str = ", ".join([f"{t.id} ({t.display_name})" for t in rs.tactics]) if rs.tactics else "None"
            techniques_str = ", ".join([f"{t.id} ({t.display_name})" for t in rs.techniques]) if rs.techniques else "None"
            logs_str = ", ".join(rs.log_sources) if rs.log_sources else "N/A"

            print(f"\n=======================================================")
            print(f" CURATED RULE SET: {rs.title}")
            print(f" Identifier      : {rs.id}")
            print(f" Category        : {rs.category_name or rs.category_id or 'N/A'}")
            print(f" Log Sources     : {logs_str}")
            print(f" MITRE Tactics   : {tactics_str}")
            print(f" MITRE Techniques: {techniques_str}")
            print(f" 7-Day Hits      : {detail.detection_count:,} detection(s)")
            print(f" Authors         : {', '.join(rs.authors) if rs.authors else 'Google Cloud Security'}")
            if rs.description:
                print(f"\n Description:\n   {rs.description.strip()}")
            print(f"=======================================================")

            if detail.deployments:
                print(f"\n--- DEPLOYMENT STATUS ({len(detail.deployments)}) ---")
                for d in detail.deployments:
                    status_str = "ENABLED" if d.enabled else "DISABLED"
                    alert_str = "ALERTING ON" if d.alerting else "ALERTING OFF"
                    print(f" Mode: {d.precision:<8s} | State: {status_str:<9s} | Alerting: {alert_str}")

            if detail.rules:
                print(f"\n--- MEMBER CURATED RULES ({len(detail.rules)}) ---")
                for idx, r in enumerate(detail.rules, 1):
                    techs = ", ".join([t.id for t in r.techniques]) if r.techniques else "N/A"
                    print(f" [{idx:2d}] {r.title}")
                    print(f"      ID: {r.id} | Severity: {r.severity} | Precision: {r.precision} | MITRE: {techs}")
            print()

        except Exception as e:
            print(f"Error inspecting curated rule set: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.curated_action == "deployments":
        try:
            res = engine.list_curated_rule_set_deployments(include_display_names=not args.no_names)
            if getattr(args, "json", False):
                print(json.dumps([
                    {"rule_set_id": d.rule_set_id, "category_id": d.category_id, "display_name": d.display_name,
                     "precision": d.precision, "enabled": d.enabled, "alerting": d.alerting}
                    for d in res.deployments
                ], indent=2))
                return
            print(f"\n=== CURATED RULE SET DEPLOYMENTS ({len(res.deployments)}) ===")
            for d in res.deployments:
                print(f"  {(d.display_name or d.rule_set_id)[:50]:50s} {d.precision:8s} enabled={d.enabled!s:5s} alerting={d.alerting}")
            if res.provenance.get("display_name_error"):
                print(f"  [!] display-name join failed: {res.provenance['display_name_error']}")
            print()
        except Exception as e:
            print(f"Error listing curated deployments: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.curated_action == "rule":
        print(f"\n[CLI] Inspecting Curated Rule: '{args.rule_id}'...")
        try:
            detail = engine.get_curated_rule(args.rule_id)
            r = detail.rule
            tactics_str = ", ".join([f"{t.id} ({t.display_name})" for t in detail.tactics]) if detail.tactics else "None"
            techs_str = ", ".join([f"{t.id} ({t.display_name})" for t in detail.techniques]) if detail.techniques else "None"

            print(f"\n=======================================================")
            print(f" CURATED RULE: {r.title}")
            print(f" Rule ID      : {r.id}")
            print(f" Severity     : {r.severity} | Precision: {r.precision} | Type: {r.rule_type}")
            print(f" Live Enabled : {'YES' if detail.live_status_enabled else 'NO'}")
            print(f" MITRE Tactics: {tactics_str}")
            print(f" MITRE Techs  : {techs_str}")
            if r.description:
                print(f"\n Description:\n   {r.description.strip()}")
            if r.false_positives:
                print(f"\n False Positives:\n   {r.false_positives.strip()}")
            print(f"=======================================================")

            if detail.rule_text:
                print(f"\n--- EXECUTABLE YARA-L RULE LOGIC ---\n")
                print(detail.rule_text)
            else:
                print("\n[Notice] Raw YARA-L logic not published for this rule.")
            print()

        except Exception as e:
            print(f"Error inspecting curated rule: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.curated_action == "metrics":
        days = args.days if args.days > 0 else 7
        print(f"\n[CLI] Querying Curated Detection Telemetry & Engine Quotas (Last {days} days)...")
        now = datetime.now(timezone.utc)
        start_iso = (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        end_iso = now.strftime("%Y-%m-%dT%H:%M:%S.000Z")

        try:
            metrics = engine.get_curated_detection_metrics(start_time=start_iso, end_time=end_iso)
            tm = metrics.tenant_metrics
            print(f"\n=== TENANT RULE ENGINE QUOTAS & STATUS ===")
            print(f" Total Active Rules : {tm.total_active_count}")
            print(f" Total Archived     : {tm.total_archived_count}")
            print(f" Total Live Rules   : {tm.total_live_rule_count} / Max {tm.max_live_rule_count}")
            print(f" Rule Quota Usage   : {tm.quota_usage} / Limit {tm.quota_limit}")

            if tm.counts_per_type:
                print("\n Live Rules Breakdown by Type:")
                for ct in tm.counts_per_type:
                    print(f"   - {ct.get('type', 'UNKNOWN'):<15s}: {ct.get('count', 0):,}")

            print(f"\n=== TOP FIRING CURATED RULE SETS (Last {days} Days) ===")
            if metrics.top_firing_rulesets:
                for idx, fs in enumerate(metrics.top_firing_rulesets[:15], 1):
                    print(f" [{idx:2d}] {fs['ruleset_name']:<45s} : {fs['count']:,} hits")
            else:
                print(" No detection hits recorded in this interval.")
            print()

        except Exception as e:
            print(f"Error fetching curated metrics: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.curated_action == "set-deployment":
        if args.enabled is None and args.alerting is None:
            print("Error: Must specify at least one state flag (--enabled/--disabled or --alerting/--no-alerting)", file=sys.stderr)
            sys.exit(1)

        prec = args.precision.upper()
        print(f"\n[CLI] Updating Curated Rule Set '{args.identifier}' deployment ({prec})...")
        try:
            res = engine.set_curated_ruleset_deployment(
                ruleset_id_or_title=args.identifier,
                precision=prec,
                enabled=args.enabled,
                alerting=args.alerting,
                sync_rules=args.sync_rules,
            )
            state_str = "ENABLED" if res.enabled else "DISABLED"
            alert_str = "ALERTING ON" if res.alerting else "ALERTING OFF"
            print(f"\n[Success] Curated Rule Set Deployment updated successfully:")
            print(f"  Resource : {res.resource_name}")
            print(f"  Precision: {res.precision}")
            print(f"  Status   : {state_str}")
            print(f"  Alerting : {alert_str}\n")
        except Exception as e:
            print(f"Error updating curated deployment: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.curated_action == "audit":
        from secops_engine_sdk.runbooks.operations.curated_detections_health import (
            generate_curated_detections_health_report,
            print_curated_detections_health_console,
        )
        days = getattr(args, "days", 7) or 7
        try:
            report = generate_curated_detections_health_report(engine=engine, days=days)
            if getattr(args, "out", None):
                with open(args.out, "w", encoding="utf-8") as f:
                    json.dump(report, f, indent=2)
                print(f"[+] Curated Detections health report saved to {args.out}")
            print_curated_detections_health_console(report, json_output=getattr(args, "json", False))
        except Exception as e:
            print(f"Error running curated detections health audit: {e}", file=sys.stderr)
            sys.exit(1)


def run_detection_cli(args):
    """Handler for Detection Telemetry Analytics, Cardinality Profiling, and Refinements Tuning."""
    engine = make_engine()

    if args.detection_action == "baseline":
        days = getattr(args, "days", 7)
        alert_state = getattr(args, "alert_state", "ALL")
        limit = getattr(args, "limit", 20)
        as_json = getattr(args, "json", False)

        try:
            batch = engine.find_top_noisy_rules(lookback_days=days, alert_state=alert_state, limit=limit)
            if as_json:
                print(json.dumps([r.raw for r in batch.rules], indent=2))
                return

            print(f"\n=== TOP NOISY DETECTION RULES (Window: {days}d | Alert State: {alert_state} | Showing {len(batch.rules)} rules) ===")
            print(f"{'#':<3s} {'RULE ID':<38s} {'TYPE':<15s} {'ALERT STATE':<14s} {'HITS':<10s} {'RULE NAME'}")
            print("-" * 120)
            for idx, r in enumerate(batch.rules, 1):
                print(f"{idx:<3d} {r.rule_id:<38s} {r.rule_type:<15s} {r.alert_state:<14s} {r.detection_count:<10d} {r.rule_name[:45]}")
        except Exception as e:
            print(f"Error executing baseline noise query: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.detection_action == "cardinality":
        rule_id = args.rule_id
        dimension = getattr(args, "dimension", "all")
        days = getattr(args, "days", 14)
        limit = getattr(args, "limit", 10)
        as_json = getattr(args, "json", False)

        try:
            report = engine.analyze_entity_cardinality(
                rule_id=rule_id,
                dimensions=[dimension],
                lookback_days=days,
                limit_per_dimension=limit,
            )
            if as_json:
                out = {
                    "rule_id": report.rule_id,
                    "time_window": report.time_window,
                    "dimensions": [
                        {
                            "dimension": d.dimension,
                            "subfield_path": d.subfield_path,
                            "records": [r.raw for r in d.records],
                        }
                        for d in report.dimensions
                    ],
                }
                print(json.dumps(out, indent=2))
                return

            print(f"\n=== ENTITY CARDINALITY DISTRIBUTION for {report.rule_id} (Window: {days}d) ===")
            for dim in report.dimensions:
                print(f"\nDimension: {dim.dimension} ({dim.subfield_path})")
                if not dim.records:
                    print("  No telemetry data recorded for this dimension.")
                    continue
                print(f"  {'#':<3s} {'COUNT':<10s} {'VALUE'}")
                print("  " + "-" * 75)
                for idx, rec in enumerate(dim.records, 1):
                    print(f"  {idx:<3d} {rec.count:<10d} {rec.value}")
        except Exception as e:
            print(f"Error analyzing entity cardinality: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.detection_action == "cases":
        rule_id = args.rule_id
        days = getattr(args, "days", 90)
        limit = getattr(args, "limit", 20)
        as_json = getattr(args, "json", False)

        try:
            batch = engine.cross_reference_rule_cases(rule_id=rule_id, lookback_days=days, limit=limit)
            if as_json:
                print(json.dumps([c.raw for c in batch.cases], indent=2))
                return

            print(f"\n=== SOAR CASES LINKED TO {rule_id} (Window: {days}d | Showing {len(batch.cases)} cases) ===")
            print(f"{'#':<3s} {'STATUS':<10s} {'CLOSE REASON':<18s} {'ROOT CAUSE':<20s} {'CASE DISPLAY NAME'}")
            print("-" * 105)
            for idx, c in enumerate(batch.cases, 1):
                reason = c.close_reason or "-"
                root = c.root_cause or "-"
                print(f"{idx:<3d} {c.status:<10s} {reason:<18s} {root:<20s} {c.display_name[:45]}")
        except Exception as e:
            print(f"Error querying case history: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.detection_action == "test-refinement":
        rule_id = args.rule_id
        query = args.query
        days = getattr(args, "days", 14)
        as_json = getattr(args, "json", False)

        try:
            res = engine.test_findings_refinement(curated_rule_ids=[rule_id], query=query, lookback_days=days)
            if as_json:
                print(json.dumps({
                    "curated_rule_id": res.curated_rule_id,
                    "query": res.query,
                    "total_detections": res.total_detections,
                    "excluded_detections": res.excluded_detections,
                    "suppression_ratio": res.suppression_ratio,
                    "raw": res.raw,
                }, indent=2))
                return

            pct = res.suppression_ratio * 100.0
            print(f"\n=== FINDINGS REFINEMENT DRY-RUN SIMULATION ===")
            print(f"Curated Rule       : {res.curated_rule_id}")
            print(f"Exclusion Query    : {res.query}")
            print(f"Evaluation Window  : {days} days")
            print(f"Total Detections   : {res.total_detections:,}")
            print(f"Excluded Detections: {res.excluded_detections:,}")
            print(f"Noise Reduction    : {pct:.2f}%")
        except Exception as e:
            print(f"Error testing findings refinement: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.detection_action == "list-refinements":
        limit = getattr(args, "limit", 100)
        as_json = getattr(args, "json", False)

        try:
            batch = engine.list_findings_refinements(page_size=limit)
            if as_json:
                print(json.dumps([r.raw for r in batch.refinements], indent=2))
                return

            print(f"\n=== TENANT UDM FINDINGS REFINEMENTS ({len(batch.refinements)} active exclusions) ===")
            print(f"{'#':<3s} {'ID':<38s} {'DISPLAY NAME':<28s} {'QUERY'}")
            print("-" * 110)
            for idx, r in enumerate(batch.refinements, 1):
                print(f"{idx:<3d} {r.id:<38s} {r.display_name:<28s} {r.query}")
        except Exception as e:
            print(f"Error listing findings refinements: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.detection_action == "create-refinement":
        name = args.name
        query = args.query
        rule_id = getattr(args, "rule_id", None)
        as_json = getattr(args, "json", False)

        try:
            rules = [rule_id] if rule_id else None
            summary = engine.create_findings_refinement(display_name=name, query=query, curated_rule_ids=rules)
            if as_json:
                print(json.dumps(summary.raw, indent=2))
                return

            print(f"\n[+] Created Findings Refinement:")
            print(f"  ID          : {summary.id}")
            print(f"  Display Name: {summary.display_name}")
            print(f"  Query       : {summary.query}")
            print(f"  Resource    : {summary.name}")
        except Exception as e:
            print(f"Error creating findings refinement: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.detection_action == "delete-refinement":
        ref_id = args.refinement_id
        try:
            res = engine.delete_findings_refinement(ref_id)
            print(f"[+] Successfully deleted findings refinement: {ref_id}")
        except Exception as e:
            print(f"Error deleting findings refinement: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.detection_action == "tune":
        rule_id = args.rule_id
        days = getattr(args, "days", 7)
        as_json = getattr(args, "json", False)

        try:
            report = engine.tune_detection(rule_id=rule_id, lookback_days=days)
            if as_json:
                print(json.dumps({
                    "rule_id": report.rule_id,
                    "rule_name": report.rule_name,
                    "rule_type": report.rule_type,
                    "validation_status": report.validation_status,
                    "proposed_refinement_query": report.proposed_refinement_query,
                    "dry_run_impact": {
                        "total_detections": report.dry_run_impact.total_detections if report.dry_run_impact else None,
                        "excluded_detections": report.dry_run_impact.excluded_detections if report.dry_run_impact else None,
                        "suppression_ratio": report.dry_run_impact.suppression_ratio if report.dry_run_impact else None,
                    } if report.dry_run_impact else None,
                }, indent=2))
                return

            print(f"\n=== DETECTION TUNING DIAGNOSTIC REPORT for {report.rule_id} ===")
            print(f"Rule Name         : {report.rule_name}")
            print(f"Rule Origin       : {report.rule_type}")
            print(f"Validation Status : {report.validation_status}")
            print(f"Proposed Exclusion: {report.proposed_refinement_query or 'None'}")
            if report.dry_run_impact:
                pct = report.dry_run_impact.suppression_ratio * 100.0
                print(f"Dry-Run Impact    : Scanned {report.dry_run_impact.total_detections:,} detections | Excluded {report.dry_run_impact.excluded_detections:,} ({pct:.2f}% reduction)")
            if report.linked_cases.cases:
                print(f"Historical Cases  : {len(report.linked_cases.cases)} case(s) found in SOAR")
        except Exception as e:
            print(f"Error tuning detection: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.detection_action == "samples":
        try:
            batch = engine.sample_detection_events(
                rule_id=args.rule_id,
                lookback_days=args.days,
                limit=args.limit,
            )
            if getattr(args, "json", False):
                print(json.dumps({
                    "rule_id": batch.rule_id,
                    "total_samples": batch.total_samples,
                    "lookback_window": batch.time_window,
                    "samples": [
                        {
                            "user": s.user,
                            "command_line": s.command_line,
                            "hostname": s.hostname,
                            "ip": s.ip,
                            "count": s.count,
                            "last_seen": s.last_seen,
                        }
                        for s in batch.samples
                    ],
                }, indent=2))
                return

            print(f"\n=== CORRELATED DETECTION EVENT SAMPLES for {batch.rule_id} ({batch.time_window}) ===")
            print(f"Total Correlated Samples: {batch.total_samples}\n")
            for idx, s in enumerate(batch.samples, 1):
                print(f"[{idx}] Count: {s.count:,} | User: {s.user or 'N/A'} | Host: {s.hostname or 'N/A'} | IP: {s.ip or 'N/A'}")
                if s.command_line:
                    print(f"    Command: {s.command_line}")
                if s.last_seen:
                    print(f"    Last Seen: {s.last_seen}")
        except Exception as e:
            print(f"Error sampling detection events: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.detection_action == "synthesize-tuning":
        try:
            prop = engine.synthesize_detection_tuning(
                rule_id=args.rule_id,
                lookback_days=args.days,
                dominance_threshold=args.dominance,
            )
            if getattr(args, "json", False):
                print(json.dumps({
                    "proposal_id": prop.proposal_id,
                    "rule_id": prop.rule_id,
                    "rule_name": prop.rule_name,
                    "status": prop.status,
                    "unsuppressed_trigger_count": prop.unsuppressed_trigger_count,
                    "projected_suppressed_count": prop.projected_suppressed_count,
                    "noise_reduction_pct": prop.noise_reduction_pct,
                    "preserved_real_alerts": prop.preserved_real_alerts,
                    "compiler_verified": prop.compiler_verified,
                    "unified_diff": prop.unified_diff,
                    "factors": prop.multi_factor_exclusion.factors if prop.multi_factor_exclusion else {},
                }, indent=2))
                return

            print(f"\n=== DETECTION TUNING PROPOSAL for {prop.rule_name} ({prop.rule_id}) ===")
            print(f"Proposal ID         : {prop.proposal_id}")
            print(f"Tuning Status       : {prop.status}")
            print(f"Baseline Triggers   : {prop.unsuppressed_trigger_count:,}")
            print(f"Projected Suppressed: {prop.projected_suppressed_count:,} ({prop.noise_reduction_pct}% noise reduction)")
            print(f"Preserved Alerts    : {prop.preserved_real_alerts:,}")
            print(f"Compiler Verified   : {prop.compiler_verified}")
            if prop.multi_factor_exclusion and prop.multi_factor_exclusion.factors:
                print(f"Multi-Factor Conjunction:")
                for k, v in prop.multi_factor_exclusion.factors.items():
                    print(f"  - {k}: {v}")
            if prop.unified_diff:
                print("\nProposed Unified Diff:")
                print(prop.unified_diff)
        except Exception as e:
            print(f"Error synthesizing detection tuning: {e}", file=sys.stderr)
            sys.exit(1)


def _read_rule_input(input_val: str) -> str:
    """Reads rule text either from direct argument or file path."""
    import os
    if os.path.exists(input_val) and os.path.isfile(input_val):
        with open(input_val, "r", encoding="utf-8") as f:
            return f.read()
    return input_val


def run_rule_cli(args):
    engine = make_engine()
    action = args.rule_action

    if action == "list":
        print(f"\n[CLI] Listing Chronicle SIEM detection rules (limit={args.limit})...")
        try:
            extra = {"all_pages": True} if getattr(args, "all", False) else {}
            res = engine.list_rules(
                page_size=args.limit,
                filter_expr=args.filter,
                view=args.view,
                **extra,
            )
            if getattr(args, "json", False):
                print(json.dumps([r.__dict__ for r in res.rules], indent=2, default=str))
                return
            print(f"\n=== CHRONICLE DETECTION RULES ({len(res.rules)} rules) ===")
            if not res.rules:
                print("  No detection rules found.")
            else:
                print(f"  {'RULE ID':45s} {'DISPLAY NAME':35s} {'SEVERITY':10s} {'TYPE':15s} {'FREQ':10s}")
                print("  " + "-" * 120)
                for r in res.rules:
                    freq = r.run_frequency or (r.allowed_run_frequencies[0] if r.allowed_run_frequencies else "-")
                    sev = r.severity or "N/A"
                    rtype = r.rule_type or "N/A"
                    dname = (r.display_name or r.rule_id or "-")[:33]
                    print(f"  {(r.rule_id or '-'):45s} {dname:35s} {sev:10s} {rtype:15s} {freq:10s}")
            print()
        except Exception as e:
            print(f"Error listing detection rules: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "get":
        print(f"\n[CLI] Fetching detection rule: '{args.rule}'...")
        try:
            r = engine.get_rule(args.rule, view=args.view)
            if getattr(args, "json", False):
                print(json.dumps(r.__dict__, indent=2, default=str))
                return
            print(f"\n=== DETECTION RULE: {r.display_name} ({r.rule_id}) ===")
            print(f"  Name            : {r.name}")
            print(f"  Rule ID         : {r.rule_id}")
            print(f"  Revision ID     : {r.revision_id or '-'}")
            print(f"  Author          : {r.author or '-'}")
            print(f"  Severity        : {r.severity}")
            print(f"  Compilation     : {r.compilation_state}")
            print(f"  Type            : {r.rule_type}")
            print(f"  Run Frequency   : {r.run_frequency or '-'}")
            print(f"  Created Time    : {r.create_time or '-'}")
            print(f"  Revision Time   : {r.revision_create_time or '-'}")
            if r.metadata:
                print(f"  Metadata        : {r.metadata}")
            if r.text:
                print("\n--- YARA-L 2.0 Code ---")
                print(r.text)
                print("-" * 23)
            print()
        except Exception as e:
            print(f"Error fetching detection rule: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "verify":
        print("\n[CLI] Verifying YARA-L rule text...")
        try:
            rule_text = _read_rule_input(args.rule_input)
            res = engine.verify_rule(rule_text)
            if getattr(args, "json", False):
                print(json.dumps(res.__dict__, indent=2, default=str))
                return
            if res.success:
                print("[+] YARA-L 2.0 Syntax Verification SUCCEEDED. Rule text is valid.")
            else:
                print("[-] YARA-L 2.0 Syntax Verification FAILED.")
                for d in res.diagnostics:
                    line_info = f"line {d.start_line}, col {d.start_column}" if d.start_line else "general"
                    print(f"  * [{d.severity}] ({line_info}): {d.message}")
            print()
        except Exception as e:
            print(f"Error verifying rule: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "create":
        print("\n[CLI] Creating detection rule...")
        try:
            rule_text = _read_rule_input(args.rule_input)
            r = engine.create_rule(rule_text)
            if getattr(args, "json", False):
                print(json.dumps(r.__dict__, indent=2, default=str))
                return
            print(f"[+] Detection rule created successfully: {r.display_name} ({r.rule_id})")
            print(f"  Compilation State: {r.compilation_state}")
            print(f"  Revision ID      : {r.revision_id}")
            print()
        except Exception as e:
            print(f"Error creating rule: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "patch":
        print(f"\n[CLI] Updating detection rule '{args.rule}'...")
        try:
            rule_text = _read_rule_input(args.rule_input)
            r = engine.patch_rule(args.rule, rule_text)
            if getattr(args, "json", False):
                print(json.dumps(r.__dict__, indent=2, default=str))
                return
            print(f"[+] Detection rule updated successfully: {r.display_name} ({r.rule_id})")
            print(f"  New Revision ID  : {r.revision_id}")
            print(f"  Compilation State: {r.compilation_state}")
            print()
        except Exception as e:
            print(f"Error updating rule: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "delete":
        print(f"\n[CLI] Deleting detection rule '{args.rule}'...")
        try:
            res = engine.delete_rule(args.rule)
            print(f"[+] Detection rule '{args.rule}' deleted successfully.")
            print()
        except Exception as e:
            print(f"Error deleting rule: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "revisions":
        print(f"\n[CLI] Listing revisions for rule '{args.rule}' (limit={args.limit})...")
        try:
            res = engine.list_rule_revisions(args.rule, page_size=args.limit)
            if getattr(args, "json", False):
                print(json.dumps([rev.__dict__ for rev in res.revisions], indent=2, default=str))
                return
            print(f"\n=== RULE REVISIONS: {args.rule} ({len(res.revisions)} revisions) ===")
            if not res.revisions:
                print("  No revisions found.")
            else:
                print(f"  {'REVISION ID':35s} {'COMPILATION':15s} {'REVISION TIME':30s} {'AUTHOR':20s}")
                print("  " + "-" * 105)
                for rev in res.revisions:
                    comp_state = rev.compilation_state or "UNKNOWN"
                    rev_time = (rev.revision_create_time or "-")[:28]
                    print(f"  {(rev.revision_id or '-'):35s} {comp_state:15s} {rev_time:30s} {rev.author or '-':20s}")
            print()
        except Exception as e:
            print(f"Error listing rule revisions: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "deployment":
        print(f"\n[CLI] Fetching deployment status for rule '{args.rule}'...")
        try:
            dep = engine.get_rule_deployment(args.rule)
            if getattr(args, "json", False):
                print(json.dumps(dep.__dict__, indent=2, default=str))
                return
            print(f"\n=== RULE DEPLOYMENT: {args.rule} ===")
            print(f"  Name            : {dep.name}")
            print(f"  Run Frequency   : {dep.run_frequency}")
            print(f"  Execution State : {dep.execution_state}")
            print(f"  Enabled         : {dep.enabled}")
            print(f"  Alerting        : {dep.alerting}")
            print(f"  Last Alert Chg  : {dep.last_alert_status_change_time or '-'}")
            print()
        except Exception as e:
            print(f"Error fetching rule deployment: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "set-deployment":
        print(f"\n[CLI] Updating deployment settings for rule '{args.rule}'...")
        try:
            enabled = True if args.enabled else (False if args.disabled else None)
            alerting = True if args.alerting else (False if args.no_alerting else None)
            dep = engine.update_rule_deployment(
                args.rule,
                enabled=enabled,
                alerting=alerting,
                run_frequency=args.frequency,
            )
            if getattr(args, "json", False):
                print(json.dumps(dep.__dict__, indent=2, default=str))
                return
            print(f"[+] Rule deployment updated: {args.rule}")
            print(f"  Run Frequency   : {dep.run_frequency}")
            print(f"  Execution State : {dep.execution_state}")
            print(f"  Enabled         : {dep.enabled}")
            print(f"  Alerting        : {dep.alerting}")
            print()
        except Exception as e:
            print(f"Error updating rule deployment: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "detections":
        batch = engine.list_rule_detections(
            args.rule_id,
            start_time=args.start,
            end_time=args.end,
            list_basis=args.basis,
            alert_state=args.alert_state,
            include_events=args.events,
            max_results=args.limit,
        )
        if args.json:
            from dataclasses import asdict

            rows = []
            for det in batch.detections:
                row = asdict(det)
                row.pop("raw", None)
                if not args.events:
                    row.pop("collection_elements", None)
                rows.append(row)
            print(json.dumps(rows, indent=2, default=str))
            return
        print(f"\n=== DETECTIONS for {batch.rule_id} ({len(batch.detections)}) ===")
        for det in batch.detections:
            when = det.detection_time.isoformat() if det.detection_time else "-"
            print(f"\n [{det.alert_state or '-'}] {when} {det.rule_name} | severity {det.severity or '-'}"
                  f" | risk {det.risk_score if det.risk_score is not None else '-'}")
            print(f"     ID: {det.detection_id}")
            if det.detection_fields:
                print("     Fields : " + ", ".join(f"{k}={v}" for k, v in det.detection_fields.items()))
            if det.mitre_techniques or det.mitre_tactics:
                print(f"     MITRE  : {', '.join(det.mitre_tactics)} | {', '.join(det.mitre_techniques)}")
            if det.url:
                print(f"     UI     : {det.url}")
        if batch.truncated:
            print(f"\n(More detections available; raise --limit above {args.limit}.)")
        print()

    elif action == "errors":
        print(f"\n[CLI] Listing rule execution errors (limit={args.limit})...")
        try:
            since_days = getattr(args, "since_days", None)
            since = datetime.now(timezone.utc) - timedelta(days=since_days) if since_days else None
            extra = {}
            if getattr(args, "all", False):
                extra["all_pages"] = True
            if since is not None:
                extra["since"] = since
            res = engine.list_rule_errors(args.rule, page_size=args.limit, **extra)
            if getattr(args, "json", False):
                print(json.dumps([err.__dict__ for err in res.errors], indent=2, default=str))
                return
            print(f"\n=== RULE EXECUTION ERRORS ({len(res.errors)} errors) ===")
            if not res.errors:
                print("  No rule execution errors found.")
            else:
                print(f"  {'RULE ID':45s} {'ERROR CODE':12s} {'START TIME':25s} {'MESSAGE':40s}")
                print("  " + "-" * 125)
                for err in res.errors:
                    print(f"  {err.rule_id:45s} {str(err.error_code):12s} {err.start_time[:24]:25s} {err.error_message[:38]:40s}")
            print()
        except Exception as e:
            print(f"Error listing rule errors: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "series":
        print(f"\n[CLI] Detection series ({args.hours}h, bucket={args.bucket})...")
        try:
            res = engine.get_rule_detection_series(lookback_hours=args.hours, bucket=args.bucket, rule_ids=args.rule)
            if getattr(args, "json", False):
                print(json.dumps([
                    {"rule_id": s.rule_id, "rule_name": s.rule_name,
                     "buckets": [[b.bucket_start.isoformat(), b.count] for b in s.buckets]}
                    for s in res.series
                ], indent=2))
                return
            print(f"\n=== DETECTION SERIES ({len(res.series)} rules, {res.total_detections} detections) ===")
            for s in res.series:
                spark = " ".join(str(b.count) for b in s.buckets)
                print(f"  {s.rule_id:45s} {s.total:6d}  {s.rule_name[:40]:40s} [{spark[:60]}]")
            print()
        except Exception as e:
            print(f"Error querying detection series: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "environments":
        print(f"\n[CLI] Rule -> SOAR environment join ({args.days}d)...")
        try:
            res = engine.get_rule_case_environments(lookback_days=args.days)
            if getattr(args, "json", False):
                print(json.dumps([
                    {"rule_id": p.rule_id, "rule_name": p.rule_name, "environment": p.environment, "case_count": p.case_count}
                    for p in res.pairs
                ], indent=2))
                return
            print(f"\n=== RULE / ENVIRONMENT PAIRS ({len(res.pairs)}) ===")
            for p in res.pairs:
                print(f"  {p.rule_id:45s} {p.environment[:25]:25s} {p.case_count:6d}  {p.rule_name[:50]}")
            print()
        except Exception as e:
            print(f"Error querying rule environments: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "audit":
        lookback = getattr(args, "lookback_days", 90)
        print(f"\n[CLI] Running Unified Detection Repository Audit (lookback_days={lookback})...")
        try:
            report = engine.audit_rules(
                include_curated=not getattr(args, "no_curated", False),
                sync_embeddings=not getattr(args, "no_sync", False),
                lookback_days=lookback,
                run_conflict_scan=not getattr(args, "no_conflict_scan", False),
                page_size=getattr(args, "limit", 1000),
            )
            if getattr(args, "json", False):
                print(json.dumps(report.to_dict(), indent=2, default=str))
                return

            print(f"\n=== UNIFIED DETECTION REPOSITORY AUDIT REPORT ===")
            print(f"  Total Rules Scanned   : {report.total_rules_scanned} ({report.customer_rules_count} Customer, {report.curated_rules_count} Curated)")
            print(f"  Vector Embeddings Sync: {report.embeddings_synced_count} written")
            print(f"  Healthy Detections    : {report.healthy_count}")
            print(f"  Silent / Inactive     : {report.silent_decay_count}")
            print(f"  Execution Failures    : {report.failing_count}")
            print(f"  Misconfigured Alerting: {report.misconfigured_count}")
            print(f"  Disabled Rules        : {report.disabled_count}")
            print(f"  Conflict / Overlaps   : {report.conflict_count}")
            print(f"  Shadowing Curated     : {report.shadowed_by_curated_count}")
            print(f"  Total 90d Detections  : {report.total_detections_90d:,}\n")

            if report.findings:
                alert_findings = [
                    f for f in report.findings
                    if (hasattr(f.status, "value") and f.status.value != "HEALTHY")
                    or f.highest_conflict_cos >= 75.0
                    or f.shadowed_by_curated_id
                ]
                if alert_findings:
                    print(f"--- ATTENTION REQUIRED ({len(alert_findings)} rules) ---")
                    print(f"  {'RULE ID':42s} {'STATUS':22s} {'DPS':6s} {'90D DET':8s} {'CONFLICT':10s} {'SHADOWED CURATED'}")
                    print("  " + "-" * 115)
                    for f in alert_findings[:40]:
                        cur_shadow = f.shadowed_by_curated_name[:25] if f.shadowed_by_curated_name else "-"
                        conf_str = f"{f.highest_conflict_cos:.0f}%" if f.highest_conflict_cos > 0 else "-"
                        st_val = f.status.value if hasattr(f.status, "value") else str(f.status)
                        print(f"  {f.rule_id[:40]:42s} {st_val[:20]:22s} {f.dps_score:5.1f} {f.detection_count_90d:8d} {conf_str:10s} {cur_shadow}")
                        if f.remediation_steps:
                            for step in f.remediation_steps[:2]:
                                print(f"    └─ Remediation: {step}")
                else:
                    print("  All scanned detection rules are healthy and active.")
            print()
            if getattr(args, "out", None):
                with open(args.out, "w", encoding="utf-8") as out_f:
                    json.dump(report.to_dict(), out_f, indent=2, default=str)
                print(f"[+] Audit report written to {args.out}\n")
        except Exception as e:
            print(f"Error executing unified rules audit: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "conflict-audit":
        print(f"\n[CLI] Auditing rule conflicts and overlaps for '{args.rule}'...")
        try:
            res = engine.audit_rule_conflicts(rule_id=args.rule, limit=args.limit)
            if getattr(args, "json", False):
                print(json.dumps(res.to_dict(), indent=2, default=str))
                return
            print(f"\n=== RULE CONFLICT AUDIT: {res.rule_name} ({res.rule_id}) ===")
            print(f"  Highest COS Score : {res.highest_cos:.1f} / 100")
            print(f"  Severity Tier     : {res.severity_tier}")
            print(f"  Live Deployed     : {res.is_live}")
            print(f"  Silent Telemetry  : {res.is_silent}")
            print(f"  Recommendation    : {res.strategic_recommendation}\n")
            if not res.conflicts:
                print("  No semantically overlapping rules found.")
            else:
                print(f"  {'CANDIDATE SIBLING':40s} {'SIMILARITY':12s} {'CONFLICT TYPE':16s} {'SEV':8s} {'COS':8s}")
                print("  " + "-" * 90)
                for p in res.conflicts:
                    print(f"  {p.similar_rule_name[:38]:40s} {p.similarity_score:12.3f} {p.conflict_type:16s} {p.impact_severity:8s} {p.cos_score:8.1f}")
                    if p.explanation:
                        print(f"    ├─ Explanation: {p.explanation}")
                    if p.consolidation_strategy:
                        print(f"    └─ Strategy   : {p.consolidation_strategy}")
            print()
        except Exception as e:
            print(f"Error auditing rule conflicts: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "conflict-batch":
        print(f"\n[CLI] Running batch rule conflict discovery across tenant rules (limit={args.limit})...")
        try:
            res = engine.batch_audit_rule_conflicts(limit=args.limit, min_cos=args.min_cos)
            if getattr(args, "json", False):
                print(json.dumps(res.to_dict(), indent=2, default=str))
                return
            print(f"\n=== BATCH RULE CONFLICT AUDIT REPORT ===")
            print(f"  Total Rules Scanned   : {res.total_rules_scanned}")
            print(f"  Total Pairs Evaluated : {res.total_pairs_evaluated}")
            print(f"  Conflict Breakdown    : {res.conflict_counts}")
            print(f"  Severity Breakdown    : {res.severity_counts}\n")
            if not res.highest_cos_rules:
                print("  No rules exceeded the minimum COS threshold.")
            else:
                print(f"  {'RULE ID':35s} {'RULE NAME':35s} {'HIGHEST COS':12s} {'TIER':15s}")
                print("  " + "-" * 100)
                for r in res.highest_cos_rules:
                    print(f"  {r.rule_id[:33]:35s} {r.rule_name[:33]:35s} {r.highest_cos:12.1f} {r.severity_tier:15s}")
            print()
        except Exception as e:
            print(f"Error executing batch rule conflict audit: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "similarity":
        print(f"\n[CLI] Finding semantically similar rules for '{args.rule}'...")
        try:
            res = engine.find_similar_rules(rule_id=args.rule, limit=args.limit)
            if getattr(args, "json", False):
                print(json.dumps(res, indent=2, default=str))
                return
            print(f"\n=== SIMILAR RULES FOR: {args.rule} ===")
            if not res:
                print("  No similar rules found.")
            else:
                print(f"  {'RULE ID':35s} {'DISPLAY NAME':35s} {'SIMILARITY':12s}")
                print("  " + "-" * 85)
                for r in res:
                    rid = r.get("rule_id", "-")
                    name = r.get("rule_name") or r.get("display_name") or "-"
                    sim = r.get("similarity_score", 0.0)
                    print(f"  {rid[:33]:35s} {name[:33]:35s} {sim:12.4f}")
            print()
        except Exception as e:
            print(f"Error finding similar rules: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "sync-embeddings":
        print(f"\n[CLI] Synchronizing rule vector embeddings (batch_size={args.batch_size}, force={args.force})...")
        try:
            res = engine.sync_rule_embeddings(batch_size=args.batch_size, force_refresh=args.force)
            if getattr(args, "json", False):
                print(json.dumps(res, indent=2, default=str))
                return
            print(f"\n=== RULE EMBEDDING SYNCHRONIZATION COMPLETE ===")
            print(f"  Total Active Rules : {res.get('total_active_rules')}")
            print(f"  Newly Embedded     : {res.get('embedded_count')}")
            print(f"  Skipped (Existing) : {res.get('skipped_count')}")
            print(f"  Batches Committed  : {res.get('batches_written')}")
            print()
        except Exception as e:
            print(f"Error synchronizing rule embeddings: {e}", file=sys.stderr)
            sys.exit(1)


def add_detect_parser(subparsers):
    det = subparsers.add_parser("detect", help="Detection Engineering stages: TDO -> synthetic events -> coverage -> rule drafts")
    sub = det.add_subparsers(dest="detect_action", required=True)
    tdo = sub.add_parser("tdo", help="Generate Threat Detection Opportunities from curated threat text")
    tdo.add_argument("threat", help="Threat text, or @file to read it from a file")
    tdo.add_argument("--max-chars", type=int, default=4000, help="Refuse longer input unless raised (default: 4000)")
    tdo.add_argument("--no-ingestion-check", action="store_true", help="Skip the tenant log-type ingestion check")
    tdo.add_argument("--out", help="Write the TDOs as JSON to this file")
    ev = sub.add_parser("events", help="Generate synthetic events for one TDO")
    ev.add_argument("tdo_file", help="JSON from 'detect tdo --out'")
    ev.add_argument("--tdo-id", help="Which TDO (default: the only one)")
    ev.add_argument("--out", help="Write the events as JSON to this file")
    cov = sub.add_parser("coverage", help="Evaluate rule coverage for synthetic events (ingests them into the tenant)")
    cov.add_argument("events_file", help="JSON from 'detect events --out'")
    cov.add_argument("--exclude-composite", action="store_true", help="Skip composite rules (faster)")
    cov.add_argument("--no-wait", action="store_true", help="Return the operation name without waiting")
    cov.add_argument("--timeout", type=float, default=3600.0, help="Seconds to wait (default: 3600)")
    cov.add_argument("--yes", action="store_true", help="Confirm: the synthetic events are ingested and evaluated by rules")
    cov.add_argument("--operation", help="Check an existing coverage operation instead of starting one")
    rules = sub.add_parser("rules", help="Generate YARA-L rule drafts for one TDO (nothing is created)")
    rules.add_argument("tdo_file", help="JSON from 'detect tdo --out'")
    rules.add_argument("--tdo-id", help="Which TDO (default: the only one)")
    rules.add_argument("--no-verify", action="store_true", help="Skip compiling the drafts")
    rules.add_argument("--out-dir", help="Write each draft to <rule_name>.yaral in this directory")
    for p in (tdo, ev, cov, rules):
        p.add_argument("--json", action="store_true", help="Print the result as JSON")


def _pick_tdo(path, tdo_id):
    data = json.load(open(path, encoding="utf-8"))
    tdos = data.get("tdos", data) if isinstance(data, dict) else data
    raws = [t.get("raw", t) for t in tdos]
    if tdo_id:
        match = [t for t in raws if t.get("id") == tdo_id]
        if not match:
            raise ValueError(f"TDO {tdo_id!r} not in {path}; ids: {[t.get('id') for t in raws]}")
        return match[0]
    if len(raws) != 1:
        raise ValueError(f"{path} has {len(raws)} TDOs; pick one with --tdo-id ({[t.get('id') for t in raws]}).")
    return raws[0]


def run_detect_cli(args):
    import os
    from dataclasses import asdict

    engine = make_engine()
    try:
        if args.detect_action == "tdo":
            threat = open(args.threat[1:], encoding="utf-8").read() if args.threat.startswith("@") else args.threat
            res = engine.generate_threat_detection_opportunities(threat, max_chars=args.max_chars,
                                                                 check_ingestion=not args.no_ingestion_check)
            if args.out:
                json.dump(asdict(res), open(args.out, "w", encoding="utf-8"), indent=2, default=str)
            if args.json:
                print(json.dumps(asdict(res), indent=2, default=str))
            else:
                print(f"{len(res.tdos)} TDO(s) from {res.threat_chars} characters in {res.seconds}s")
                for t in res.tdos:
                    ing = ""
                    if t.log_type_ingestion is not None:
                        ing = f" | ingested: {', '.join(t.ingested_log_types) or 'none'}"
                    print(f"  [{t.id}] {t.summary}")
                    print(f"       {', '.join(t.techniques) or '-'} | log types: {', '.join(t.log_types) or '-'}{ing}")
            warnings = res.warnings
        elif args.detect_action == "events":
            res = engine.generate_synthetic_events(_pick_tdo(args.tdo_file, args.tdo_id))
            if args.out:
                json.dump(asdict(res), open(args.out, "w", encoding="utf-8"), indent=2, default=str)
            if args.json:
                print(json.dumps(asdict(res), indent=2, default=str))
            else:
                print(f"{len(res.events)} synthetic events for TDO {res.tdo_id} in {res.seconds}s")
                for i, ev in enumerate(res.events, 1):
                    print(f"  {i:>2} {ev.event_timestamp or '-'} {ev.event_type or '-'} {ev.log_type or '-'}")
            warnings = res.warnings
        elif args.detect_action == "coverage":
            if args.operation:
                res = engine.get_rule_coverage(args.operation)
            else:
                data = json.load(open(args.events_file, encoding="utf-8"))
                udms = [ev["udm_json"] for ev in data.get("events", [])]
                res = engine.evaluate_rule_coverage(data.get("tdo_id", ""), udms, confirm=args.yes,
                                                    exclude_composite=args.exclude_composite, wait=not args.no_wait,
                                                    timeout_s=args.timeout)
            if args.json:
                print(json.dumps(asdict(res), indent=2, default=str))
            else:
                state = "covered" if res.covered else ("not covered" if res.covered is False else "pending")
                print(f"TDO {res.tdo_id}: {state} | operation {res.operation or '-'} | {res.seconds or '-'}s")
                for m in res.matches:
                    print(f"  matched {m.rule_id} {m.rule_name or ''}".rstrip())
            warnings = res.warnings
        else:
            res = engine.generate_rule_drafts(_pick_tdo(args.tdo_file, args.tdo_id), verify=not args.no_verify)
            if args.out_dir:
                os.makedirs(args.out_dir, exist_ok=True)
                for i, r in enumerate(res.rules):
                    name = r.rule_name or f"rule_{i}"
                    with open(os.path.join(args.out_dir, f"{name}.yaral"), "w", encoding="utf-8") as fh:
                        fh.write(r.rule_text)
            if args.json:
                print(json.dumps(asdict(res), indent=2, default=str))
            else:
                print(f"{len(res.rules)} rule draft(s) for TDO {res.tdo_id} in {res.seconds}s (not created)")
                for r in res.rules:
                    ok = {True: "compiles", False: "does not compile", None: "not verified"}[r.compiles]
                    print(f"  {r.rule_name or '-'} | {ok} | {r.meta.get('technique', '-')} | {r.meta.get('description', '')[:90]}")
            warnings = res.warnings
    except (ValueError, RuntimeError) as ex:  # RuntimeError includes SecOpsApiError (for example a 503)
        print(f"Error: {ex}", file=sys.stderr)
        sys.exit(1)
    for w in warnings:
        print(f"Warning: {w}", file=sys.stderr)

