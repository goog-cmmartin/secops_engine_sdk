"""CLI commands: Runbooks, monitoring, cost, ingestion hygiene, cartography, MITRE, cloud status."""

import json
import sys




from secops_engine_sdk.clients.cli._common import make_engine


def add_runbook_parser(subparsers):
    # Runbook command group
    runbook_parser = subparsers.add_parser("runbook", help="List and execute autonomous SecOps incident response and threat hunting runbooks")
    runbook_sub = runbook_parser.add_subparsers(dest="runbook_action", required=True)

    runbook_list = runbook_sub.add_parser("list", help="List available autonomous SecOps runbooks")

    runbook_run = runbook_sub.add_parser("run", help="Execute an autonomous SecOps runbook")
    runbook_run.add_argument(
        "name",
        choices=[
            "case-ai-triage",
            "autonomous_case_ai_triage",
            "tenant-settings-audit",
            "tenant_settings_audit",
            "data-table-inventory",
            "data_table_inventory",
            "yara-l-rules-audit",
            "yara_l_rules_audit",
            "soar-playbook-inventory",
            "playbook-inventory",
            "soar_playbook_inventory",
            "soar-playbook-health",
            "soar_playbook_health",
            "playbook-health",
            "curated-detections-health",
            "curated_detections_health",
            "weekly-soc-report",
            "weekly_soc_report",
            "daily-emerging-threats",
            "daily_emerging_threats_review",
        ],
        help="Name of the runbook to execute",
    )
    runbook_run.add_argument("--case-id", "-c", help="Target SecOps case ID (required for case-ai-triage)")
    runbook_run.add_argument("--lookback-days", type=int, default=14, help="Threat hunt telemetry lookback days (default: 14)")
    runbook_run.add_argument("--limit", type=int, default=50, help="Per-query threat hunt event cap (default: 50)")
    runbook_run.add_argument("--timeout", type=float, default=90.0, help="Summary polling timeout in seconds (default: 90)")
    runbook_run.add_argument("--out", "-o", help="Filepath to save report output (for tenant-settings-audit)")
    runbook_mode = runbook_run.add_mutually_exclusive_group()
    runbook_mode.add_argument(
        "--dry-run", dest="dry_run", action="store_true", default=True,
        help="Execute in read-only preview mode (default)",
    )
    runbook_mode.add_argument(
        "--apply", "--no-dry-run", dest="dry_run", action="store_false",
        help="Apply live case mutations (case-ai-triage escalates only when hunt hits corroborate)",
    )
    runbook_run.add_argument("--days", type=int, help="daily-emerging-threats: new collections from the last N days (default 1; 3 on Mondays)")
    runbook_run.add_argument("--week-start", help="weekly-soc-report: Monday of the week (YYYY-MM-DD, UTC); default last full week")
    runbook_run.add_argument(
        "--force-escalate", action="store_true",
        help="case-ai-triage: escalate even without hunt hits (requires --apply)",
    )


def add_monitoring_parser(subparsers):
    # Cloud Monitoring command
    mon_parser = subparsers.add_parser("monitoring", help="Query Google Cloud Monitoring time series for Chronicle metrics")
    mon_sub = mon_parser.add_subparsers(dest="monitoring_action", required=True)

    mon_query = mon_sub.add_parser("query", help="Execute raw Cloud Monitoring time series filter query")
    mon_query.add_argument("filter", help="Cloud Monitoring filter expression (e.g. 'metric.type = starts_with(\"chronicle.googleapis.com/\")')")
    mon_query.add_argument("--hours", type=int, default=24, help="Lookback window in hours (default: 24)")
    mon_query.add_argument("--start", help="Start RFC3339 timestamp")
    mon_query.add_argument("--end", help="End RFC3339 timestamp")
    mon_query.add_argument("--period", default="3600s", help="Alignment period duration string (default: 3600s)")
    mon_query.add_argument("--aligner", default="ALIGN_SUM", help="Per-series aligner (default: ALIGN_SUM)")
    mon_query.add_argument("--reducer", help="Cross-series reducer (e.g. REDUCE_SUM, REDUCE_MEAN)")
    mon_query.add_argument("--group-by", nargs="*", help="Group by fields")
    mon_query.add_argument("--limit", type=int, default=50, help="Max time series streams (default: 50)")
    mon_query.add_argument("--json", action="store_true", help="Output raw JSON")

    mon_health = mon_sub.add_parser("chronicle-health", help="Quick Chronicle ingestion and normalizer telemetry overview")
    mon_health.add_argument("--hours", type=int, default=24, help="Lookback window in hours (default: 24)")
    mon_health.add_argument("--log-type", help="Optional log type filter")
    mon_health.add_argument("--json", action="store_true", help="Output raw JSON")


def add_cost_parser(subparsers):
    # FinOps / Cost Optimization command
    cost_parser = subparsers.add_parser("cost", help="Analyze Chronicle log ingestion telemetry, multi-tier pricing, and FinOps recommendations")
    cost_sub = cost_parser.add_subparsers(dest="cost_action", required=True)

    cost_analyze = cost_sub.add_parser("analyze", help="Execute live ingestion telemetry analysis and compute FinOps recommendations")
    cost_analyze.add_argument("--days", "-d", type=int, default=7, help="Lookback window in days (default: 7)")
    cost_analyze.add_argument("--tier", "-t", choices=["STANDARD", "ENTERPRISE", "ENTERPRISE_PLUS"], default="ENTERPRISE", help="Subscription pricing tier (default: ENTERPRISE)")
    cost_analyze.add_argument("--bloat-threshold", type=int, default=2048, help="Bloat threshold in bytes per event (default: 2048)")
    cost_analyze.add_argument("--json", action="store_true", help="Output raw JSON")

    cost_latest = cost_sub.add_parser("latest", help="Fetch most recent log cost analysis report from Evidence Fabric")
    cost_latest.add_argument("--json", action="store_true", help="Output raw JSON")


def add_ingestion_hygiene_parser(subparsers):
    # Ingestion Labels & Namespaces Hygiene command
    ingestion_parser = subparsers.add_parser("ingestion-hygiene", help="Audit active Ingestion Labels, UDM Namespaces, and Data RBAC alignment")
    ingestion_sub = ingestion_parser.add_subparsers(dest="ingestion_action", required=True)

    ing_analyze = ingestion_sub.add_parser("analyze", help="Execute complete telemetry labels, namespaces, and Data RBAC hygiene audit")
    ing_analyze.add_argument("--days", "-d", type=int, default=7, help="Lookback window in days (default: 7)")
    ing_analyze.add_argument("--json", action="store_true", help="Output raw JSON")

    ing_labels = ingestion_sub.add_parser("labels", help="List active ingestion labels across log types")
    ing_labels.add_argument("--days", "-d", type=int, default=7, help="Lookback window in days (default: 7)")
    ing_labels.add_argument("--json", action="store_true", help="Output raw JSON")

    ing_ns = ingestion_sub.add_parser("namespaces", help="List active UDM namespaces and inspect RFC 1918 relevance")
    ing_ns.add_argument("--days", "-d", type=int, default=7, help="Lookback window in days (default: 7)")
    ing_ns.add_argument("--json", action="store_true", help="Output raw JSON")

    ing_rbac = ingestion_sub.add_parser("rbac-check", help="Audit Data Access Labels against active telemetry tags")
    ing_rbac.add_argument("--json", action="store_true", help="Output raw JSON")


def add_cartography_parser(subparsers):
    # Tenant Cartography & Telemetry Profiling command
    cartography_parser = subparsers.add_parser(
        "cartography", help="Survey tenant data topography, UDM identity fidelity density, and entity graph lineage"
    )
    cartography_sub = cartography_parser.add_subparsers(dest="cartography_action", required=True)

    cart_survey = cartography_sub.add_parser("survey", help="Execute complete tenant telemetry survey and generate Attested Computation")
    cart_survey.add_argument("--days", "-d", type=int, default=7, help="Lookback window in days (default: 7)")
    cart_survey.add_argument("--limit", "-l", type=int, default=20, help="Results limit per dimension (default: 20)")
    cart_survey.add_argument("--export", "-e", help="Optional markdown output path for Attested Computation")
    cart_survey.add_argument("--json", action="store_true", help="Output raw JSON")

    cart_id = cartography_sub.add_parser("identity", help="Survey UDM identity fidelity density matrix across log types")
    cart_id.add_argument("--days", "-d", type=int, default=7, help="Lookback window in days (default: 7)")
    cart_id.add_argument("--limit", "-l", type=int, default=50, help="Display limit (default: 50)")
    cart_id.add_argument("--json", action="store_true", help="Output raw JSON")

    cart_graph = cartography_sub.add_parser("graph", help="Survey entity graph lineage, vendors, and longevity")
    cart_graph.add_argument("--days", "-d", type=int, default=7, help="Lookback window in days (default: 7)")
    cart_graph.add_argument("--limit", "-l", type=int, default=50, help="Display limit (default: 50)")
    cart_graph.add_argument("--json", action="store_true", help="Output raw JSON")

    cart_vol = cartography_sub.add_parser("volume", help="Survey telemetry volume Pareto distribution")
    cart_vol.add_argument("--days", "-d", type=int, default=7, help="Lookback window in days (default: 7)")
    cart_vol.add_argument("--limit", "-l", type=int, default=50, help="Display limit (default: 50)")
    cart_vol.add_argument("--json", action="store_true", help="Output raw JSON")


def add_mitre_parser(subparsers):
    # MITRE ATT&CK Strategic Mapping & Gap Analysis command
    mitre_parser = subparsers.add_parser(
        "mitre", help="Map detection rules and telemetry against MITRE ATT&CK matrix and threat profiles"
    )
    mitre_sub = mitre_parser.add_subparsers(dest="mitre_action", required=True)

    mitre_audit = mitre_sub.add_parser("audit", help="Audit tenant MITRE ATT&CK coverage, score, and gaps")
    mitre_audit.add_argument("--profile", "-p", default="global_baseline", help="Threat profile ID (default: global_baseline)")
    mitre_audit.add_argument("--days", "-d", type=int, default=7, help="Ingestion telemetry lookback in days (default: 7)")
    mitre_audit.add_argument("--sync", action="store_true", help="Force sync rules cache before audit")
    mitre_audit.add_argument("--json", action="store_true", help="Output raw JSON")
    mitre_audit.add_argument("--report", "-r", action="store_true", help="Generate executive Markdown report")

    mitre_sync = mitre_sub.add_parser("sync", help="Sync custom and curated detection rules into Firestore cache")
    mitre_sync.add_argument("--force", "-f", action="store_true", help="Force full refresh")
    mitre_sync.add_argument("--no-curated", action="store_true", help="Exclude Google curated rules")
    mitre_sync.add_argument("--limit", "-l", type=int, default=None, help="Limit max rules processed")
    mitre_sync.add_argument("--json", action="store_true", help="Output raw JSON")

    mitre_profiles = mitre_sub.add_parser("profiles", help="List available threat profiles and high-risk weights")
    mitre_profiles.add_argument("--json", action="store_true", help="Output raw JSON")

    mitre_tech = mitre_sub.add_parser("technique", help="List rules covering a specific MITRE ATT&CK technique")
    mitre_tech.add_argument("--id", "-i", required=True, help="MITRE Technique ID (e.g. T1059.001)")
    mitre_tech.add_argument("--json", action="store_true", help="Output raw JSON")


def add_cloud_status_parser(subparsers):
    # Cloud Status command
    status_parser = subparsers.add_parser(
        "cloud-status",
        help="Monitor Google Cloud SecOps service status, outages, and regional incidents from status.cloud.google.com",
    )
    status_sub = status_parser.add_subparsers(dest="status_action", required=True)

    status_incidents = status_sub.add_parser("incidents", help="Query live Google Cloud Security Status incidents")
    status_incidents.add_argument("--service", "-s", default="Google SecOps", help="Service name filter (default: 'Google SecOps')")
    status_incidents.add_argument("--active-only", "-a", action="store_true", help="Filter for only active disruptions")
    status_incidents.add_argument("--region", "-r", default=None, help="Filter by cloud region (e.g. europe-west3, us)")
    status_incidents.add_argument("--days", "-d", type=int, default=30, help="Lookback window in days (default: 30)")
    status_incidents.add_argument("--json", action="store_true", help="Output raw JSON")

    status_report = status_sub.add_parser("report", help="Audit overall Google SecOps platform health and disruptions")
    status_report.add_argument("--service", "-s", default="Google SecOps", help="Service name filter (default: 'Google SecOps')")
    status_report.add_argument("--region", "-r", default=None, help="Filter by cloud region")
    status_report.add_argument("--days", "-d", type=int, default=14, help="Recent incidents lookback in days (default: 14)")
    status_report.add_argument("--json", action="store_true", help="Output raw JSON")

    status_correlate = status_sub.add_parser("correlate", help="Correlate a status incident with tenant telemetry and guidance")
    status_correlate.add_argument("incident_id", help="Cloud status incident ID (e.g. XAZXzkY1Yg2GwXWnFw6M)")
    status_correlate.add_argument("--json", action="store_true", help="Output raw JSON")


def run_mitre_cli(args):
    import json
    engine = make_engine()

    if args.mitre_action == "sync":
        print("\n[CLI] Synchronizing detection rules into MITRE cache...")
        res = engine.sync_mitre_rules(
            force_refresh=args.force,
            include_curated=not args.no_curated,
            max_rules=args.limit,
        )
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2, default=str))
            return
        print(f"Status: {res.get('status')}")
        print(f"Rules Processed: {res.get('rules_processed')}")
        print(f"Techniques Found: {res.get('techniques_found')}")
        print(f"Tactics Found: {res.get('tactics_found')}")
        print(f"Curated Rules: {res.get('curated_rules_count')}")
        print(f"Custom Rules: {res.get('custom_rules_count')}")

    elif args.mitre_action == "profiles":
        profiles = engine.list_mitre_threat_profiles()
        if getattr(args, "json", False):
            print(json.dumps(profiles, indent=2, default=str))
            return
        print("\n" + "=" * 70)
        print(" MITRE ATT&CK THREAT PROFILES")
        print("=" * 70)
        for p in profiles:
            pid = p.get('id') or p.get('profile_id', 'unknown')
            print(f"- {pid:<24} | {p.get('name')}")
            print(f"  Description: {p.get('description')}")
            print(f"  Baseline Techniques: {p.get('relevant_techniques', 0)}")
            print(f"  High-Risk Weights:   {p.get('high_risk_techniques_count', 0)}\n")

    elif args.mitre_action == "technique":
        rules = engine.get_technique_rules(args.id)
        if getattr(args, "json", False):
            print(json.dumps(rules, indent=2, default=str))
            return
        print(f"\n[CLI] Rules mapped to MITRE Technique {args.id}: {len(rules)} found\n")
        for r in rules:
            rid = r.get("rule_id", "Unknown")
            name = r.get("display_name", rid)
            is_curated = "CURATED" if r.get("is_curated") else "CUSTOM"
            enabled = "ENABLED" if r.get("enabled") else "DISABLED"
            print(f"- [{is_curated}] [{enabled}] {name} ({rid})")
            if r.get("mitre_tactics"):
                print(f"  Tactics: {', '.join(r.get('mitre_tactics'))}")

    elif args.mitre_action == "audit":
        if args.sync:
            print("[CLI] Syncing rules cache before audit...")
            engine.sync_mitre_rules(force_refresh=True)

        print(f"\n[CLI] Auditing MITRE ATT&CK coverage (profile='{args.profile}', lookback={args.days}d)...")
        assessment = engine.analyze_mitre_coverage(
            profile_id=args.profile,
            sync_cache_if_empty=True,
            time_unit="DAY",
            time_value=str(args.days),
        )

        if getattr(args, "report", False):
            rep = engine.generate_mitre_report(assessment=assessment, profile_id=args.profile)
            if getattr(args, "json", False):
                print(json.dumps(rep, indent=2, default=str))
            else:
                print("\n" + rep.get("markdown", ""))
            return

        if getattr(args, "json", False):
            print(json.dumps(assessment.to_dict(), indent=2, default=str))
            return

        print("\n" + "=" * 70)
        print(f" MITRE ATT&CK STRATEGIC COVERAGE: {assessment.profile_name.upper()}")
        print("=" * 70)
        print(f" Contextual Coverage Score:   {assessment.coverage_score:.1f}%")
        print(f" Validated Covered Techniques:{assessment.validated_technique_count}")
        print(f" Active Rules Evaluated:      {assessment.enabled_rules_count} / {assessment.total_rules_evaluated}")
        print(f" Tactical Visibility:        {assessment.visibility_tactics_count} / 14 tactics")
        print(f" Tactical Detections:         {assessment.detection_tactics_count} / 14 tactics")
        print("-" * 70)
        print(f" Resilient Techniques (>=2 rules): {len(assessment.resilient_techniques)}")
        print(f" Fragile Techniques (1 rule):      {len(assessment.fragile_techniques)}")
        print(f" Visibility Gaps (Telemetry Missing): {len(assessment.visibility_gaps)}")
        print(f" Detection Gaps (Rules Missing):      {len(assessment.detection_gaps)}")
        print(f" Blind Tactics:                       {len(assessment.blind_tactics)} {assessment.blind_tactics}")
        print(f" Critical Technique Gaps:             {len(assessment.critical_techniques)}")
        print("=" * 70 + "\n")


def run_cloud_status_cli(args):
    import json
    engine = make_engine()

    if args.status_action == "incidents":
        incidents = engine.query_cloud_status_incidents(
            service_name=args.service if args.service != "all" else None,
            only_active=args.active_only,
            region=args.region,
            lookback_days=args.days,
        )
        if getattr(args, "json", False):
            print(json.dumps([i.to_dict() for i in incidents], indent=2, default=str))
            return

        print("\n" + "=" * 78)
        print(" GOOGLE CLOUD SECURITY STATUS INCIDENTS")
        print("=" * 78)
        print(f"Service Filter: {args.service or 'ALL'} | Active Only: {args.active_only} | Lookback: {args.days}d")
        print(f"Found: {len(incidents)} incident(s)\n")

        for inc in incidents:
            state_str = "⚠️ ACTIVE" if inc.is_active else "✓ RESOLVED"
            print(f"- [{state_str}] {inc.id} | Severity: {inc.severity} | Impact: {inc.status_impact}")
            print(f"  Description: {inc.external_desc}")
            print(f"  Begin: {inc.begin} | End: {inc.end or 'Ongoing'}")
            if inc.currently_affected_locations:
                locs = ", ".join(l.id for l in inc.currently_affected_locations)
                print(f"  Affected Locations: {locs}")
            print(f"  URL: {inc.public_url}\n")

    elif args.status_action == "report":
        report = engine.audit_cloud_service_status(
            service_name=args.service,
            region=args.region,
            lookback_days=args.days,
        )
        if getattr(args, "json", False):
            print(json.dumps(report.to_dict(), indent=2, default=str))
            return

        health_icon = "✓" if report.overall_health == "HEALTHY" else "⚠️"
        print("\n" + "=" * 78)
        print(f" GOOGLE CLOUD SECOPS PLATFORM HEALTH REPORT: {health_icon} {report.overall_health}")
        print("=" * 78)
        print(f"As of:              {report.as_of}")
        print(f"Status Summary:     {report.status_summary}")
        print(f"Active Incidents:   {len(report.active_incidents)}")
        print(f"Recent Resolved:    {len(report.recent_resolved)} (past {args.days} days)")
        print(f"Total Evaluated:    {report.total_incidents}\n")

        if report.active_incidents:
            print("ACTIVE DISRUPTIONS:")
            for inc in report.active_incidents:
                print(f"  ⚠️ {inc.id}: {inc.external_desc}")
                print(f"     Severity: {inc.severity} | Impact: {inc.status_impact} | URL: {inc.public_url}")
            print()

        if report.recent_resolved:
            print("RECENTLY RESOLVED INCIDENTS:")
            for inc in report.recent_resolved[:5]:
                print(f"  ✓ {inc.id}: {inc.external_desc}")
                print(f"    Resolved: {inc.end} | URL: {inc.public_url}")
            print()

    elif args.status_action == "correlate":
        res = engine.correlate_cloud_incident(args.incident_id)
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2, default=str))
            return

        print("\n" + "=" * 78)
        print(f" CLOUD INCIDENT TELEMETRY CORRELATION: {args.incident_id}")
        print("=" * 78)
        print(f"Status:             {'⚠️ ACTIVE' if res.get('is_active') else '✓ RESOLVED'}")
        print(f"Severity:           {res.get('severity')} | Impact: {res.get('status_impact')}")
        print(f"Description:        {res.get('external_desc')}")
        print(f"Affected Regions:   {', '.join(res.get('affected_regions', [])) or 'Global/Unspecified'}")
        print(f"Public URL:         {res.get('public_url')}\n")
        print("OPERATIONAL GUIDANCE & RECOMMENDATION:")
        print(f"  -> {res.get('correlated_recommendation')}\n")


def run_cartography_cli(args):
    engine = make_engine()
    if args.cartography_action == "survey":
        print(f"\n[CLI] Surveying tenant telemetry topography (lookback={args.days}d, limit={args.limit})...")
        profile = engine.generate_tenant_telemetry_profile(days=args.days, limit=args.limit)
        if getattr(args, "json", False):
            print(json.dumps(profile.to_dict(), indent=2, default=str))
            return
        if getattr(args, "export", None):
            engine.export_attested_computation_markdown(profile, output_path=args.export)
            print(f"[CLI] Exported Attested Computation to: {args.export}")

        print("\n" + "=" * 80)
        print(" GOOGLE SECOPS TENANT TELEMETRY & IDENTITY CARTOGRAPHY")
        print("=" * 80)
        print(f"  Summary               : {profile.summary}")
        print(f"  Profiled At           : {profile.profiled_at}")
        print(f"  Observation Window    : {profile.observation_window_days} Days")
        print(f"  Total Events Observed : {profile.total_events_observed:,}")
        print(f"  Total Graph Entities  : {profile.total_graph_entities_observed:,}")
        print(f"  Identity Sources      : {len(profile.identity_metrics)}")
        print(f"  Graph Sources         : {len(profile.graph_sources)}")
        print(f"  Volume Sources        : {len(profile.volume_metrics)}")

        print("\n[TOP IDENTITY SOURCES (Distinct Principal Users)]")
        for im in profile.identity_metrics[:5]:
            print(f"  • {im.log_type:28s} Principal Users: {im.principal_user_id:6,d} | Target Users: {im.target_user_id:6,d}")

        print("\n[TOP GRAPH SOURCES (Entity Count)]")
        for gs in profile.graph_sources[:5]:
            print(f"  • {gs.log_type:28s} ({gs.vendor_name or '-'} / {gs.product_name or '-'}): {gs.total_entities:,}")

        print("\n[TOP VOLUME PARETO]")
        for vm in profile.volume_metrics[:5]:
            print(f"  • {vm.log_type:28s} Event Count: {vm.event_count:,}")

    elif args.cartography_action == "identity":
        print(f"\n[CLI] Surveying UDM Identity Fidelity Density Matrix (lookback={args.days}d)...")
        metrics = engine.get_identity_fidelity(days=args.days, limit=args.limit)
        if getattr(args, "json", False):
            print(json.dumps([m.to_dict() for m in metrics], indent=2, default=str))
            return
        print(f"\nDiscovered {len(metrics)} active log sources with identity values:")
        print(f"  {'Log Type':28s} {'Princ User':12s} {'Princ Email':12s} {'Tgt User':10s} {'Tgt Email':10s}")
        print("  " + "-" * 75)
        for m in metrics:
            print(f"  {m.log_type:28s} {m.principal_user_id:12,d} {m.principal_user_email_address:12,d} {m.target_user_id:10,d} {m.target_user_email_address:10,d}")

    elif args.cartography_action == "graph":
        print(f"\n[CLI] Surveying Entity Graph Lineage & Provenance (lookback={args.days}d)...")
        sources = engine.get_entity_graph_lineage(days=args.days, limit=args.limit)
        if getattr(args, "json", False):
            print(json.dumps([s.to_dict() for s in sources], indent=2, default=str))
            return
        print(f"\nDiscovered {len(sources)} entity graph bindings:")
        print(f"  {'Log Type':25s} {'Source Type':18s} {'Vendor':20s} {'Total Entities':15s}")
        print("  " + "-" * 80)
        for s in sources:
            print(f"  {s.log_type:25s} {s.entity_source:18s} {(s.vendor_name or '-'):20s} {s.total_entities:15,d}")

    elif args.cartography_action == "volume":
        print(f"\n[CLI] Surveying Telemetry Volume Pareto (lookback={args.days}d)...")
        volumes = engine.get_log_source_volume_pareto(days=args.days, limit=args.limit)
        if getattr(args, "json", False):
            print(json.dumps([v.to_dict() for v in volumes], indent=2, default=str))
            return
        print(f"\nDiscovered {len(volumes)} active telemetry log sources:")
        for idx, v in enumerate(volumes, 1):
            print(f"  {idx:2d}. {v.log_type:28s} -> {v.event_count:12,d} events")


def run_ingestion_hygiene_cli(args):
    engine = make_engine()
    if args.ingestion_action == "analyze":
        print(f"\n[CLI] Analyzing ingestion labels, namespaces, and Data RBAC (lookback={args.days}d)...")
        report = engine.analyze_labels_and_namespaces(lookback_days=args.days)
        if getattr(args, "json", False):
            print(json.dumps(report.to_dict(), indent=2, default=str))
            return

        print("\n" + "=" * 80)
        print(" GOOGLE SECOPS INGESTION LABELS & NAMESPACES HYGIENE AUDIT")
        print("=" * 80)
        print(f"  Lookback Window          : {report.lookback_window}")
        print(f"  Total Labelled Events    : {report.total_labelled_events:,}")
        print(f"  Total Namespaced Events  : {report.total_namespaced_events:,}")
        print(f"  Untagged Default Events  : {report.total_untagged_events:,}")
        print(f"  Active Ingestion Labels  : {len(report.active_ingestion_labels)}")
        print(f"  Active UDM Namespaces    : {len(report.active_namespaces)}")
        print(f"  Data RBAC Scopes / Labels: {len(report.data_rbac_references)}")
        print(f"  Hygiene Findings         : {len(report.findings)}")
        print("-" * 80)

        if report.findings:
            print("\n=== HYGIENE FINDINGS ===")
            for idx, f in enumerate(report.findings, 1):
                print(f"  {idx}. [{f.severity}] {f.title}")
                print(f"     Category   : {f.category}")
                print(f"     Description: {f.description}")
                if f.affected_log_types:
                    print(f"     Affected Log Types: {', '.join(f.affected_log_types)}")
                print(f"     Remediation: {f.remediation_guidance}")
                print()

        print("\n=== ACTIVE INGESTION LABELS ===")
        print(f"  {'LABEL KEY':30s} {'EVENTS':12s} {'AUTO':6s} {'LOG TYPES':40s}")
        print("  " + "-" * 90)
        for lbl in report.active_ingestion_labels[:12]:
            auto_tag = "YES" if lbl.is_auto_generated else "NO"
            types_str = ", ".join(lbl.log_types[:4])
            if len(lbl.log_types) > 4:
                types_str += f" (+{len(lbl.log_types) - 4} more)"
            print(f"  {lbl.label_key:30s} {lbl.event_count:12,d} {auto_tag:6s} {types_str:40s}")

        print("\n=== ACTIVE UDM NAMESPACES ===")
        print(f"  {'NAMESPACE':35s} {'EVENTS':12s} {'RFC1918':8s} {'LOG TYPES':35s}")
        print("  " + "-" * 90)
        for ns in report.active_namespaces[:10]:
            rfc_tag = "YES" if ns.is_network_rfc1918_relevant else "NO"
            types_str = ", ".join(ns.log_types[:3])
            if len(ns.log_types) > 3:
                types_str += f" (+{len(ns.log_types) - 3} more)"
            print(f"  {ns.namespace:35s} {ns.event_count:12,d} {rfc_tag:8s} {types_str:35s}")

    elif args.ingestion_action == "labels":
        print(f"\n[CLI] Querying active ingestion labels (lookback={args.days}d)...")
        labels = engine.analyze_ingestion_labels(lookback_days=args.days)
        if getattr(args, "json", False):
            print(json.dumps([l.to_dict() for l in labels], indent=2, default=str))
            return
        print(f"\nFound {len(labels)} active ingestion labels:")
        for l in labels:
            auto_str = " (auto-generated)" if l.is_auto_generated else ""
            print(f"  - {l.label_key}: {l.event_count:,} events across {len(l.log_types)} log types{auto_str}")

    elif args.ingestion_action == "namespaces":
        print(f"\n[CLI] Querying active UDM namespaces (lookback={args.days}d)...")
        namespaces = engine.analyze_namespaces(lookback_days=args.days)
        if getattr(args, "json", False):
            print(json.dumps([n.to_dict() for n in namespaces], indent=2, default=str))
            return
        print(f"\nFound {len(namespaces)} active UDM namespaces:")
        for n in namespaces:
            rfc_str = " (RFC 1918 network relevant)" if n.is_network_rfc1918_relevant else ""
            print(f"  - {n.namespace}: {n.event_count:,} events across {len(n.log_types)} log types{rfc_str}")

    elif args.ingestion_action == "rbac-check":
        print("\n[CLI] Auditing Data RBAC labels against active telemetry tags...")
        refs = engine.audit_data_rbac_alignment()
        if getattr(args, "json", False):
            print(json.dumps([r.to_dict() for r in refs], indent=2, default=str))
            return
        print(f"\nAudited {len(refs)} Data Access Labels:")
        for r in refs:
            status_symbol = "✓" if r.status == "ACTIVE_MATCH" else "✗"
            print(f"  [{status_symbol}] {r.display_name} ({r.label_id}) -> {r.status}")
            if r.extracted_label_keys:
                print(f"      Referenced Ingestion Labels: {r.extracted_label_keys}")
            if r.extracted_namespaces:
                print(f"      Referenced Namespaces: {r.extracted_namespaces}")


def run_cost_cli(args):
    engine = make_engine()
    if args.cost_action == "analyze":
        print(f"\n[CLI] Analyzing ingestion cost and FinOps optimization (lookback={args.days}d, tier={args.tier})...")
        report = engine.analyze_log_costs(
            lookback_days=args.days,
            pricing_tier=args.tier,
            bloat_threshold_bytes=args.bloat_threshold,
        )
        if getattr(args, "json", False):
            print(json.dumps(report.to_dict(), indent=2, default=str))
            return

        print("\n" + "=" * 80)
        print(" CHRONICLE LOG INGESTION FINOPS & COST OPTIMIZATION REPORT")
        print("=" * 80)
        print(f"  Lookback Window          : {report.lookback_window}")
        print(f"  Total Ingested Events    : {report.total_events:,}")
        print(f"  Total Ingested Volume    : {report.total_volume_gb:,.2f} GB ({report.total_volume_gib:,.2f} GiB)")
        print(f"  Monthly Spend (Standard) : ${report.total_projected_monthly_spend_standard:,.2f} / mo")
        print(f"  Monthly Spend (Enterprise): ${report.total_projected_monthly_spend_enterprise:,.2f} / mo (Selected)")
        print(f"  Monthly Spend (Ent Plus) : ${report.total_projected_monthly_spend_enterprise_plus:,.2f} / mo")
        print(f"  Bloated Sources (>2KB)   : {len(report.bloated_sources)}")
        print(f"  Total Potential Savings  : ${report.total_potential_savings_usd:,.2f} / mo")
        print("-" * 80)

        print("\n=== TOP INGESTION VOLUME DRIVERS ===")
        print(f"  {'LOG TYPE':35s} {'EVENTS':12s} {'VOLUME (GB)':14s} {'AVG BYTES/EVT':15s} {'ENTERPRISE $/MO':15s}")
        print("  " + "-" * 95)
        for m in report.top_volume_drivers[:10]:
            bloat_flag = " [BLOATED]" if m.is_bloated else ""
            print(f"  {m.log_type:35s} {m.event_count:12,d} {m.volume_gb_decimal:14,.2f} {m.avg_event_size_bytes:15,.1f}{bloat_flag} ${m.cost_enterprise:14,.2f}")

        if report.bloated_sources:
            print(f"\n=== BLOATED LOG SOURCES (> {args.bloat_threshold} bytes/event) ===")
            print(f"  {'LOG TYPE':35s} {'AVG BYTES':12s} {'EVENTS':12s} {'VOLUME (GB)':12s}")
            print("  " + "-" * 75)
            for b in report.bloated_sources[:8]:
                print(f"  {b.log_type:35s} {b.avg_event_size_bytes:12,.1f} {b.event_count:12,d} {b.volume_gb_decimal:12,.2f}")

        if report.recommendations:
            print("\n=== FINOPS SAVINGS RECOMMENDATIONS ===")
            for idx, rec in enumerate(report.recommendations, 1):
                print(f"  {idx}. [{rec.category}] {rec.title}")
                print(f"     Target Log Type: {rec.log_type}")
                print(f"     Projected Monthly Savings: ${rec.potential_monthly_savings_usd:,.2f} / mo ({rec.potential_volume_savings_gb:,.2f} GB/mo)")
                print(f"     Implementation: {rec.implementation_guidance}")
                print()

    elif args.cost_action == "latest":
        latest = engine.get_latest_log_costs(fallback_if_empty=True)
        if not latest:
            print("[CLI] No persisted log cost report found in Evidence Fabric.")
            return
        if getattr(args, "json", False):
            print(json.dumps(latest, indent=2, default=str))
            return
        print(f"\n=== LATEST LOG COST REPORT ({latest.get('cost_id', 'latest')}) ===")
        print(f"  Saved At                 : {latest.get('saved_at', '-')}")
        print(f"  Total Ingested Volume    : {latest.get('total_volume_gb', 0):,.2f} GB")
        print(f"  Monthly Spend (Enterprise): ${latest.get('total_projected_monthly_spend_enterprise', 0):,.2f} / mo")
        print(f"  Potential Savings        : ${latest.get('total_potential_savings_usd', 0):,.2f} / mo")
        print(f"  Recommendations Count    : {len(latest.get('recommendations', []))}")


def run_monitoring_cli(args):
    engine = make_engine()
    if args.monitoring_action == "query":
        res = engine.query_cloud_monitoring(
            filter_str=args.filter,
            start_time=args.start,
            end_time=args.end,
            hours=args.hours,
            alignment_period=args.period,
            per_series_aligner=args.aligner,
            cross_series_reducer=args.reducer,
            group_by_fields=args.group_by,
            page_size=args.limit,
        )
        if getattr(args, "json", False):
            out = {
                "total_series": res.total_series,
                "filter_applied": res.filter_applied,
                "time_interval": res.time_interval,
                "projects_queried": res.projects_queried,
                "time_series": [s.raw for s in res.time_series],
            }
            print(json.dumps(out, indent=2))
            return

        print(f"\n=== Google Cloud Monitoring Time Series ({res.total_series} series) ===")
        print(f"Filter   : {res.filter_applied}")
        print(f"Interval : {res.time_interval}")
        print(f"Projects : {', '.join(res.projects_queried)}\n")
        for i, s in enumerate(res.time_series, 1):
            print(f"[{i}] Metric: {s.metric_type}")
            if s.metric_labels:
                labels_str = ", ".join(f"{k}={v}" for k, v in s.metric_labels.items())
                print(f"    Labels: {labels_str}")
            print(f"    Resource: {s.resource_type} ({s.metric_kind} / {s.value_type})")
            print(f"    Data Points ({len(s.points)}):")
            for p in s.points[:10]:
                print(f"      - {p.end_time}: {p.value}")
            if len(s.points) > 10:
                print(f"      ... ({len(s.points) - 10} more points)")
            print()

    elif args.monitoring_action == "chronicle-health":
        print(f"\n=== Chronicle Health Telemetry (Last {args.hours} Hours) ===")
        ingestion = engine.get_chronicle_ingestion_metrics(hours=args.hours, log_type=args.log_type)
        normalizer = engine.get_chronicle_normalizer_metrics(hours=args.hours, log_type=args.log_type)
        api = engine.get_chronicle_api_metrics(hours=args.hours)

        if getattr(args, "json", False):
            out = {
                "hours": args.hours,
                "ingestion_series_count": ingestion.total_series,
                "normalizer_series_count": normalizer.total_series,
                "api_series_count": api.total_series,
                "ingestion": [s.raw for s in ingestion.time_series],
                "ingestion_by_log_type": ingestion.to_dict(),
                "normalizer": [s.raw for s in normalizer.time_series],
                "api": [s.raw for s in api.time_series],
            }
            print(json.dumps(out, indent=2))
            return

        print(f"Ingestion ({ingestion.metric_type}, {ingestion.alignment_period} buckets): {len(ingestion.series)} log types")
        for s in ingestion.series:
            latest_val = s.points[-1].value if s.points else "N/A"
            print(f"  - log_type={s.log_type}: total={s.total:,} latest={latest_val} ({len(s.points)} points)")

        print(f"\nNormalizer Streams : {normalizer.total_series}")
        for s in normalizer.time_series:
            latest_val = s.points[0].value if s.points else "N/A"
            lt = s.metric_labels.get("log_type", "all")
            print(f"  - {s.metric_type} (log_type={lt}): {latest_val}")

        print(f"\nAPI Request Streams: {api.total_series}")
        for s in api.time_series:
            latest_val = s.points[0].value if s.points else "N/A"
            code = s.metric_labels.get("response_code_class", "total")
            print(f"  - {s.metric_type} (code={code}): {latest_val}")
        print()


def run_runbook_cli(args):
    if args.runbook_action == "list":
        print("\n=== Available Autonomous SecOps Runbooks ===")
        print("  1. case-ai-triage (autonomous_case_ai_triage)")
        print("     Category : Incident Response")
        print("     Summary  : 4-stage loop: Gemini AI Summary -> Indicator Extraction -> UDM Threat Hunt -> Incident Escalation & Audit Comment")
        print("     Usage    : secops runbook run case-ai-triage --case-id <ID> [--apply] [--force-escalate]")
        print()
        print("  2. tenant-settings-audit (tenant_settings_audit)")
        print("     Category : Operations & Governance")
        print("     Summary  : Complete audit of Root Instance, Gemini AI/UEBA, Pipelines, SOAR Settings, and Topography")
        print("     Usage    : secops runbook run tenant-settings-audit [--out <FILE>]")
        print()
        print("  3. data-table-inventory (data_table_inventory)")
        print("     Category : Operations & Governance")
        print("     Summary  : Comprehensive audit of Chronicle SIEM Data Tables: schemas, columns, types, owners, TTL, and timestamps")
        print("     Usage    : secops runbook run data-table-inventory [--out <FILE>]")
        print()
        print("  4. yara-l-rules-audit (yara_l_rules_audit)")
        print("     Category : Operations & Detection Engineering")
        print("     Summary  : Audit all custom YARA-L detection rules: deployment status, authoring, compilation, and error cross-correlation")
        print("     Usage    : secops runbook run yara-l-rules-audit [--out <FILE>]")
        print()
        print("  5. soar-playbook-inventory (soar_playbook_inventory / playbook-inventory)")
        print("     Category : Operations & SOAR Automation")
        print("     Summary  : Comprehensive audit of SOAR Playbooks & Blocks: types (REGULAR/NESTED), enabled status, priority, and environment mappings")
        print("     Usage    : secops runbook run soar-playbook-inventory [--out <FILE>]")
        print()
        print("  6. curated-detections-health (curated_detections_health)")
        print("     Category : Operations & Detection Engineering")
        print("     Summary  : Health check & hygiene audit across Curated Rule Sets: misconfiguration risks (BROAD alerting), top firing rules, newest/oldest intelligence")
        print("     Usage    : secops runbook run curated-detections-health [--days <N>] [--out <FILE>]")
        print()
        print("  7. soar-playbook-health (soar_playbook_health / playbook-health)")
        print("     Category : Operations & SOAR Automation")
        print("     Summary  : Comprehensive SOAR Playbook Health Check: failure rates, faulted connector actions, queue latency, and Playbook Dashboard (SOAR) telemetry")
        print("     Usage    : secops runbook run soar-playbook-health [--lookback-days <N>] [--out <FILE>]")
        print()
        print("  8. weekly-soc-report (weekly_soc_report)")
        print("     Category : Metrics & Reporting (SOC Manager)")
        print("     Summary  : Calendar-week MTTx KPIs vs the week before, outcomes, noisy rules, SLA, workload; CSV/data table export via the module CLI")
        print("     Usage    : secops runbook run weekly-soc-report [--week-start YYYY-MM-DD] [--out <FILE>]")
        print("     Export   : python -m secops_engine_sdk.runbooks.operations.weekly_soc_report --help")
        print()
        print("  9. daily-emerging-threats (daily_emerging_threats_review)")
        print("     Category : Threat Intelligence (TI Analyst)")
        print("     Summary  : Daily Emerging Threats brief: new vs ongoing, entities, hunt windows, covering rule status")
        print("     Usage    : secops runbook run daily-emerging-threats [--days <N>] [--out <FILE>]")
        print("     Actions  : python -m secops_engine_sdk.runbooks.threat_intel.daily_emerging_threats_review --help")
        print()
    elif args.runbook_action == "run":
        if args.name in ("case-ai-triage", "autonomous_case_ai_triage"):
            if not (args.case_id or "").strip():
                print("Error: --case-id is required for case-ai-triage.", file=sys.stderr)
                sys.exit(2)
            if args.force_escalate and args.dry_run:
                print("Error: --force-escalate requires --apply.", file=sys.stderr)
                sys.exit(2)
            from secops_engine_sdk.runbooks.incident_response.autonomous_case_ai_triage import run_autonomous_case_ai_triage
            run_autonomous_case_ai_triage(
                case_id=args.case_id,
                hunt_lookback_days=args.lookback_days,
                hunt_receive_limit=args.limit,
                summary_timeout_sec=args.timeout,
                dry_run=args.dry_run,
                force_escalate=args.force_escalate,
            )
        elif args.name in ("tenant-settings-audit", "tenant_settings_audit"):
            import json
            from secops_engine_sdk.runbooks.operations.tenant_settings_audit import generate_tenant_settings_report
            report = generate_tenant_settings_report()
            rendered = json.dumps(report, indent=2)
            if getattr(args, "out", None):
                with open(args.out, "w", encoding="utf-8") as f:
                    f.write(rendered)
                print(f"[+] Audit report written to {args.out}")
            else:
                print(rendered)
        elif args.name in ("data-table-inventory", "data_table_inventory"):
            import json
            from secops_engine_sdk.runbooks.operations.data_table_inventory import (
                generate_data_table_inventory_report,
                print_data_table_inventory_console,
            )
            report = generate_data_table_inventory_report()
            if getattr(args, "out", None):
                with open(args.out, "w", encoding="utf-8") as f:
                    json.dump(report, f, indent=2)
                print(f"[+] Data table inventory written to {args.out}")
            else:
                print_data_table_inventory_console(report)
        elif args.name in ("yara-l-rules-audit", "yara_l_rules_audit"):
            import json
            from secops_engine_sdk.runbooks.operations.yara_l_rules_audit import (
                generate_yara_l_rules_audit_report,
                print_yara_l_rules_audit_console,
            )
            report = generate_yara_l_rules_audit_report()
            if getattr(args, "out", None):
                with open(args.out, "w", encoding="utf-8") as f:
                    json.dump(report, f, indent=2)
                print(f"[+] YARA-L rules audit written to {args.out}")
            else:
                print_yara_l_rules_audit_console(report)
        elif args.name in ("soar-playbook-inventory", "playbook-inventory", "soar_playbook_inventory"):
            import json
            from secops_engine_sdk.runbooks.operations.soar_playbook_inventory import (
                generate_playbook_inventory_report,
                print_playbook_inventory_console,
            )
            report = generate_playbook_inventory_report()
            if getattr(args, "out", None):
                with open(args.out, "w", encoding="utf-8") as f:
                    json.dump(report, f, indent=2)
                print(f"[+] SOAR Playbook inventory written to {args.out}")
            else:
                print_playbook_inventory_console(report)
        elif args.name in ("curated-detections-health", "curated_detections_health"):
            import json
            from secops_engine_sdk.runbooks.operations.curated_detections_health import (
                generate_curated_detections_health_report,
                print_curated_detections_health_console,
            )
            days = getattr(args, "lookback_days", 7) or 7
            report = generate_curated_detections_health_report(days=days)
            if getattr(args, "out", None):
                with open(args.out, "w", encoding="utf-8") as f:
                    json.dump(report, f, indent=2)
                print(f"[+] Curated Detections health audit written to {args.out}")
            else:
                print_curated_detections_health_console(report)
        elif args.name in ("soar-playbook-health", "soar_playbook_health", "playbook-health"):
            import json
            from secops_engine_sdk.runbooks.operations.soar_playbook_health import (
                generate_soar_playbook_health_report,
                print_soar_playbook_health_console,
            )
            days = getattr(args, "lookback_days", 7) or 7
            report = generate_soar_playbook_health_report(days=days)
            if getattr(args, "out", None):
                with open(args.out, "w", encoding="utf-8") as f:
                    json.dump(report, f, indent=2)
                print(f"[+] SOAR Playbook health audit written to {args.out}")
            else:
                print_soar_playbook_health_console(report)
        elif args.name in ("weekly-soc-report", "weekly_soc_report"):
            from secops_engine_sdk.runbooks.operations.weekly_soc_report import main as weekly_main
            argv: list = []
            if getattr(args, "week_start", None):
                argv += ["--week-start", args.week_start]
            if getattr(args, "out", None):
                argv += ["--out", args.out]
            weekly_main(argv)
        elif args.name in ("daily-emerging-threats", "daily_emerging_threats_review"):
            from secops_engine_sdk.runbooks.threat_intel.daily_emerging_threats_review import main as daily_main
            daily_argv = ["--days", str(getattr(args, "days", None) or 1)]
            if getattr(args, "out", None):
                daily_argv += ["--out", args.out]
            daily_main(daily_argv)
