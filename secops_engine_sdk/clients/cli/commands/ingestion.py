"""CLI commands: Feeds, pipelines, feed schemas, parsers."""

import json
import sys




from secops_engine_sdk.clients.cli._common import make_engine


def add_feed_parser(subparsers):
    # Feeds command
    feed_parser = subparsers.add_parser("feed", help="Explore ingestion feeds and source configurations")
    feed_sub = feed_parser.add_subparsers(dest="feed_action", required=True)
    feed_list = feed_sub.add_parser("list", help="List and filter ingestion feeds")
    feed_list.add_argument("query", nargs="?", default="", help="Optional keyword filter")
    feed_list.add_argument("--source", "-s", help="Filter by feed source type (e.g. AMAZON_S3_V2)")
    feed_list.add_argument("--log-type", "-l", help="Filter by log type (e.g. CS_EDR)")
    feed_list.add_argument("--state", help="Filter by state (e.g. ACTIVE)")
    feed_list.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")
    feed_get = feed_sub.add_parser("get", help="Get full feed configuration and source settings")
    feed_get.add_argument("identifier", help="Feed UUID or display name")
    feed_timestamp = feed_sub.add_parser("timestamp-audit", help="Audit ingestion timestamp deltas, latency bottlenecks, and clock skews")
    feed_timestamp.add_argument("--days", "-d", type=int, default=7, help="Lookback window in days (default: 7)")
    feed_timestamp.add_argument("--clear-cache", action="store_true", default=True, help="Bypass cache for live freshness (default: True)")
    feed_timestamp.add_argument("--json", action="store_true", help="Output as JSON")
    feed_timestamp.add_argument("--no-persist", dest="persist", action="store_false", default=True, help="Do not write the report to the Evidence Fabric store (read-only run)")

    feed_create = feed_sub.add_parser("create", help="Create a feed (ACTIVE immediately)")
    feed_create.add_argument("--name", required=True, help="Display name")
    feed_create.add_argument("--log-type", required=True, help="Log type ID, e.g. OKTA")
    feed_create.add_argument("--source-type", required=True, help="Feed source type, e.g. HTTPS_PUSH_WEBHOOK")
    feed_create.add_argument("--settings-file", help="JSON file with the source type's settings (keeps secrets out of shell history)")
    feed_create.add_argument("--namespace", help="Asset namespace")
    feed_create.add_argument("--label", action="append", default=[], help="Ingestion label key=value (repeatable)")
    feed_create.add_argument("--json", action="store_true", help="Output JSON")
    feed_update = feed_sub.add_parser("update", help="Update a feed's name, settings, namespace or labels")
    feed_update.add_argument("feed_id")
    feed_update.add_argument("--name", help="New display name")
    feed_update.add_argument("--settings-file", help="JSON file with replacement settings")
    feed_update.add_argument("--namespace", help="New asset namespace")
    feed_update.add_argument("--label", action="append", default=None, help="Replacement label key=value (repeatable)")
    feed_update.add_argument("--json", action="store_true", help="Output JSON")
    for verb, help_text in (("enable", "Enable (resume) a feed"), ("disable", "Disable (pause) a feed"),
                            ("delete", "Delete a feed permanently (needs --yes)"),
                            ("generate-secret", "Rotate an HTTPS push feed secret (needs --yes)")):
        sub = feed_sub.add_parser(verb, help=help_text)
        sub.add_argument("feed_id")
        if verb in ("delete", "generate-secret"):
            sub.add_argument("--yes", action="store_true", help="Confirm")
        if verb == "generate-secret":
            sub.add_argument("--show-secret", action="store_true",
                             help="Required: print the new secret (shown once; the old one stops working)")
        sub.add_argument("--json", action="store_true", help="Output JSON")


def add_pipeline_parser(subparsers):
    # Pipelines command
    pipeline_parser = subparsers.add_parser("pipeline", help="Explore Data Processing Pipelines and Bindplane SaaS integrations")
    pipeline_sub = pipeline_parser.add_subparsers(dest="pipeline_action", required=True)
    pipe_list = pipeline_sub.add_parser("list", help="List and filter Data Processing Pipelines")
    pipe_list.add_argument("query", nargs="?", default="", help="Optional keyword filter")
    pipe_list.add_argument("--log-type", "-l", help="Filter by log type stream")
    pipe_list.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")
    pipe_get = pipeline_sub.add_parser("get", help="Get full pipeline transform rules and Bindplane URL")
    pipe_get.add_argument("identifier", help="Pipeline UUID or display name")


def add_feed_schema_parser(subparsers):
    # Feed Schemas command
    schema_parser = subparsers.add_parser("feed-schema", help="Inspect supported feed source types and log type schemas")
    schema_sub = schema_parser.add_subparsers(dest="schema_action", required=True)
    schema_sources = schema_sub.add_parser("sources", help="List supported feed source types")
    schema_sources.add_argument("--limit", type=int, default=100, help="Results limit (default: 100)")
    schema_logtypes = schema_sub.add_parser("log-types", help="List log type schemas for a feed source type")
    schema_logtypes.add_argument("source_type", help="Target feed source type (e.g. AMAZON_S3, GCS)")
    schema_logtypes.add_argument("--include-field-schemas", action="store_true", default=False, help="Include verbose details field schemas")
    schema_logtypes.add_argument("--limit", type=int, default=100, help="Results limit (default: 100)")


def add_parser_parser(subparsers):
    # Parsers command
    parser_cmd = subparsers.add_parser("parser", help="Explore SIEM parsers, log types catalog, parser extensions, and settings")
    parser_sub = parser_cmd.add_subparsers(dest="parser_action", required=True)

    parser_list = parser_sub.add_parser("list", help="List and filter SIEM parsers across log types")
    parser_list.add_argument("query", nargs="?", default="", help="Optional keyword filter")
    parser_list.add_argument("--log-type", "-l", default="-", help="Filter by log type (or '-' for all, default: '-')")
    parser_list.add_argument("--creator", "-c", choices=["GOOGLE", "CUSTOMER", "ALL"], default="ALL", help="Filter by creator (default: ALL)")
    parser_list.add_argument("--state", "-s", choices=["ACTIVE", "INACTIVE", "ALL"], default="ALL", help="Filter by parser state (default: ALL)")
    parser_list.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")

    parser_get = parser_sub.add_parser("get", help="Get full parser details and decoded Logstash CBN code")
    parser_get.add_argument("log_type", help="Target log type (e.g. AQUA_TRACEE_CUSTOM, GCP_IDS)")
    parser_get.add_argument("parser_id", nargs="?", default=None, help="Optional parser ID (defaults to active/latest)")
    parser_get.add_argument("--show-cbn", action="store_true", default=False, help="Display decoded Logstash CBN filter code")

    parser_logtypes = parser_sub.add_parser("log-types", help="List supported ingestion log types in the catalog")
    parser_logtypes.add_argument("query", nargs="?", default="", help="Optional keyword filter")
    parser_logtypes.add_argument("--limit", type=int, default=100, help="Results limit (default: 100)")

    parser_exts = parser_sub.add_parser("extensions", help="List and filter parser extensions")
    parser_exts.add_argument("query", nargs="?", default="", help="Optional keyword filter")
    parser_exts.add_argument("--log-type", "-l", default="-", help="Filter by log type (or '-' for all, default: '-')")
    parser_exts.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")

    parser_ext_get = parser_sub.add_parser("extension-get", help="Get full parser extension details, snippets, and test logs")
    parser_ext_get.add_argument("log_type", help="Target log type (e.g. CS_EDR)")
    parser_ext_get.add_argument("extension_id", help="Parser extension UUID")
    parser_ext_get.add_argument("--show-snippet", action="store_true", default=False, help="Display decoded Logstash CBN snippet")
    parser_ext_get.add_argument("--show-log", action="store_true", default=False, help="Display decoded sample test log")

    parser_setting = parser_sub.add_parser("setting", help="Get autonomous parsing settings for a log type")
    parser_setting.add_argument("log_type", help="Target log type (e.g. POWERSHELL)")

    parser_run = parser_sub.add_parser("run", help="Run a parser configuration against a raw log string or file")
    parser_run.add_argument("log_type", help="Target log type (e.g. PAN_FIREWALL, CS_EDR)")
    parser_run.add_argument("--log-text", "-t", help="Raw log string to parse")
    parser_run.add_argument("--log-file", "-f", help="Path to file containing raw log string")
    parser_run.add_argument("--cbn-file", help="Optional path to custom Logstash CBN filter file (defaults to active parser)")
    parser_run.add_argument("--format", choices=["text", "json"], default="text", help="Output format (default: text)")

    parser_create = parser_sub.add_parser("create", help="Create an INACTIVE custom parser from a CBN file")
    parser_create.add_argument("log_type", help="Target log type (e.g. CUSTOM_CSV_LOG)")
    parser_create.add_argument("--file", "-f", required=True, help="Path to the parser (CBN) code file")
    parser_create.add_argument("--sample-file", action="append", default=[],
                               help="Sample raw log file to test first (repeatable; one log per file)")
    parser_create.add_argument("--no-validate-empty", action="store_true",
                               help="Send validated_on_empty_logs=false")
    parser_create.add_argument("--no-wait", action="store_true", help="Do not wait for server validation")
    parser_create.add_argument("--skip-validation", action="store_true",
                               help="Skip the 30-day log validation (log types without recent logs)")
    parser_create.add_argument("--json", action="store_true", help="Output JSON")

    parser_copy = parser_sub.add_parser("copy", help="Copy a prebuilt parser (the copy becomes ACTIVE immediately)")
    parser_copy.add_argument("log_type")
    parser_copy.add_argument("parser_id", help="Prebuilt parser ID to copy")
    parser_copy.add_argument("--yes", action="store_true", help="Confirm the copy becomes the active parser")
    parser_copy.add_argument("--json", action="store_true", help="Output JSON")

    for verb, help_text in (
        ("activate", "Activate a parser after validation (refuses a FAIL verdict unless --force)"),
        ("deactivate", "Deactivate an ACTIVE parser (falls back to the prebuilt parser)"),
        ("delete", "Delete a CUSTOM parser (--force for an ACTIVE parser)"),
    ):
        sub = parser_sub.add_parser(verb, help=help_text)
        sub.add_argument("log_type")
        sub.add_argument("parser_id")
        sub.add_argument("--force", action="store_true", help="Override the safety check")
        sub.add_argument("--json", action="store_true", help="Output JSON")

    ext_create = parser_sub.add_parser("extension-create",
                                       help="Create a parser extension from a CBN snippet (dry run + validation)")
    ext_create.add_argument("log_type")
    ext_create.add_argument("--snippet-file", required=True, help="Path to the extension CBN snippet")
    ext_create.add_argument("--log-file", required=True, help="Path to one raw sample log the snippet applies to")
    ext_create.add_argument("--sample-file", action="append", default=[],
                            help="Extra raw sample log file for the dry run (repeatable)")
    ext_create.add_argument("--skip-validation", action="store_true",
                            help="Skip the 30-day log validation (log types without recent logs)")
    ext_create.add_argument("--no-dry-run", action="store_true", help="Skip the dry run against the active parser")
    ext_create.add_argument("--no-wait", action="store_true", help="Do not wait for server validation")
    ext_create.add_argument("--force", action="store_true", help="Create even if the dry run fails")
    ext_create.add_argument("--json", action="store_true", help="Output JSON")
    for verb, help_text in (
        ("extension-activate", "Make a parser extension LIVE (archives the current LIVE extension)"),
        ("extension-delete", "Delete a parser extension (LIVE included)"),
    ):
        sub = parser_sub.add_parser(verb, help=help_text)
        sub.add_argument("log_type")
        sub.add_argument("extension_id")
        if verb == "extension-activate":
            sub.add_argument("--force", action="store_true", help="Activate even if REJECTED")
        sub.add_argument("--json", action="store_true", help="Output JSON")

    parser_diag = parser_sub.add_parser("diagnose-unparsed", help="Find unparsed raw logs and test them against active parser to diagnose ingestion errors")
    parser_diag.add_argument("log_type", help="Target log type (e.g. PAN_FIREWALL, GCP_IDS)")
    parser_diag.add_argument("--lookback-hours", type=int, default=168, help="Lookback window in hours (default: 168)")
    parser_diag.add_argument("--limit", type=int, default=5, help="Max unparsed logs to diagnose (default: 5)")
    parser_diag.add_argument("--format", choices=["table", "json"], default="table", help="Output format (default: table)")


def run_feed_cli(args):
    engine = make_engine()
    if args.feed_action == "list":
        query = args.query
        source = args.source
        log_type = args.log_type
        state = args.state
        limit = args.limit

        print(f"\n[CLI] Searching Ingestion Feeds (query='{query}', source='{source}', log_type='{log_type}', state='{state}')...")
        try:
            batch = engine.search_feeds(
                query=query,
                feed_source_type=source,
                log_type=log_type,
                state=state,
                limit=limit,
            )
            print(f"\n=== INGESTION FEEDS (Showing {len(batch.feeds)} of {batch.total_count}) ===")
            if not batch.feeds:
                print("  No feeds matched search criteria.")
            else:
                print(f"  {'FEED ID':38s} {'STATE':10s} {'SOURCE TYPE':20s} {'LOG TYPE':20s} {'DISPLAY NAME'}")
                print("  " + "-" * 110)
                for f in batch.feeds:
                    print(f"  {f.id:38s} {f.state:10s} {f.feed_source_type:20s} {f.log_type:20s} {f.display_name}")
            print()
        except Exception as e:
            print(f"Error listing feeds: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.feed_action == "get":
        target = args.identifier
        print(f"\n[CLI] Retrieving Feed: '{target}'...")
        try:
            detail = engine.get_feed(target)
            f = detail.summary
            print(f"\n=== FEED: {f.display_name} ===")
            print(f"  ID               : {f.id}")
            print(f"  Name             : {f.name}")
            print(f"  State            : {f.state}")
            print(f"  Feed Source Type : {f.feed_source_type}")
            print(f"  Log Type         : {f.log_type}")
            print(f"  Reference ID     : {f.reference_id}")

            if detail.details:
                print("\n--- Source Configuration Details ---")
                for k, v in detail.details.items():
                    if not isinstance(v, (dict, list)):
                        print(f"  {k:20s}: {v}")
            print()
        except Exception as e:
            print(f"Error fetching feed: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.feed_action in ("create", "update", "enable", "disable", "delete", "generate-secret"):
        import json as json_mod

        def _labels(items):
            out = {}
            for item in items or []:
                key, sep, value = item.partition("=")
                if not sep or not key:
                    raise ValueError(f"Invalid --label {item!r}: expected key=value")
                out[key] = value
            return out

        def _settings(path):
            if not path:
                return None
            with open(path, encoding="utf-8") as fh:
                data = json_mod.load(fh)
            if not isinstance(data, dict):
                raise ValueError("--settings-file must contain a JSON object")
            return data

        try:
            if args.feed_action == "create":
                fres = engine.create_feed(args.name, args.log_type, args.source_type, settings=_settings(args.settings_file),
                                          namespace=args.namespace, labels=_labels(args.label) or None)
            elif args.feed_action == "update":
                fres = engine.update_feed(args.feed_id, display_name=args.name, settings=_settings(args.settings_file),
                                          namespace=args.namespace,
                                          labels=_labels(args.label) if args.label is not None else None)
            elif args.feed_action == "enable":
                fres = engine.enable_feed(args.feed_id)
            elif args.feed_action == "disable":
                fres = engine.disable_feed(args.feed_id)
            elif args.feed_action == "delete":
                fres = engine.delete_feed(args.feed_id, confirm=args.yes)
            else:
                if not args.show_secret:
                    raise ValueError("generate-secret replaces the current secret and the new one is shown only once; "
                                     "rerun with --yes --show-secret")
                fres = engine.generate_feed_secret(args.feed_id, confirm_rotation=args.yes)
        except (ValueError, OSError) as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(2)
        show_secret = getattr(args, "show_secret", False)
        if args.json:
            from dataclasses import asdict

            frow = asdict(fres)
            print(json_mod.dumps(frow, indent=2, default=str))
            return
        print(f"\n[{fres.action.upper()}] feed {fres.feed_id} ({fres.display_name or '-'})")
        print(f"     Source/Log : {fres.feed_source_type or '-'} / {fres.log_type or '-'}")
        print(f"     State      : {fres.previous_state or '-'} -> {fres.state or '-'}")
        if fres.update_mask:
            print(f"     Mask       : {fres.update_mask}")
        if fres.secret and show_secret:
            print(f"     Secret     : {fres.secret}")
        for warning in fres.warnings:
            print(f"     Note       : {warning}")
        print()

    elif args.feed_action == "timestamp-audit":
        days = args.days
        clear_cache = args.clear_cache
        print(f"\n[CLI] Auditing Telemetry Timestamp Integrity ({days}-day window, clear_cache={clear_cache})...")
        try:
            report = engine.audit_timestamp_integrity(days=days, clear_cache=clear_cache, persist=getattr(args, "persist", True))
            if getattr(args, "json", False):
                print(json.dumps(report.to_dict(), indent=2))
                return

            print(f"\n=== INGESTION TIMESTAMP INTEGRITY & LATENCY AUDIT ({report.days} Days) ===")
            print(f"  Total Feeds Audited  : {report.total_log_types_audited}")
            print(f"  Healthy Feeds        : {report.healthy_count}")
            print(f"  New Anomalies        : {report.new_anomalies_count}")
            print(f"  Previously Known     : {report.previously_known_count}")
            print(f"  Resolved Anomalies   : {report.resolved_count}")
            print(f"  Clock Skews (Δt < 0) : {report.total_skewed_events:,}")
            print(f"  Severe Delays (>2h)  : {report.total_delayed_events:,}")
            print()
            if report.top_skewed_log_types:
                print("  --- TOP CLOCK SKEW LOG SOURCES (Δt < 0h / NTP Drift) ---")
                print(f"  {'LOG TYPE':25s} {'TOTAL':12s} {'AVG DELTA':12s} {'Δt < 0h (SKEW)':16s} {'STATE'}")
                print("  " + "-" * 75)
                for r in report.top_skewed_log_types[:5]:
                    print(f"  {r.log_type:25s} {r.total:<12,d} {r.average_difference_minutes:<12.1f} {r.cnt_lt_0_hours:<16,d} {r.progression_state.value}")
                print()
            if report.top_delayed_log_types:
                print("  --- TOP INGESTION DELAY LOG SOURCES (Δt > 2h / Bottlenecks) ---")
                print(f"  {'LOG TYPE':25s} {'TOTAL':12s} {'AVG DELTA':12s} {'>2h DELAY':16s} {'STATE'}")
                print("  " + "-" * 75)
                for r in report.top_delayed_log_types[:5]:
                    print(f"  {r.log_type:25s} {r.total:<12,d} {r.average_difference_minutes:<12.1f} {r.cnt_gt_2_hours:<16,d} {r.progression_state.value}")
                print()
            if report.narrative:
                print("  --- OPERATIONAL NARRATIVE & ADVISORY ---")
                print(report.narrative.strip())
                print()
        except Exception as e:
            print(f"Error auditing timestamp integrity: {e}", file=sys.stderr)
            sys.exit(1)


def run_pipeline_cli(args):
    engine = make_engine()
    if args.pipeline_action == "list":
        query = args.query
        log_type = args.log_type
        limit = args.limit

        print(f"\n[CLI] Searching Data Processing Pipelines (query='{query}', log_type='{log_type}')...")
        try:
            batch = engine.search_log_processing_pipelines(
                query=query,
                log_type=log_type,
                limit=limit,
            )
            print(f"\n=== LOG PROCESSING PIPELINES (Showing {len(batch.pipelines)} of {batch.total_count}) ===")
            if not batch.pipelines:
                print("  No pipelines matched search criteria.")
            else:
                print(f"  {'PIPELINE ID':38s} {'PROCS':6s} {'STREAMS':25s} {'DISPLAY NAME'}")
                print("  " + "-" * 100)
                for p in batch.pipelines:
                    streams_str = ", ".join(p.streams)[:24]
                    print(f"  {p.id:38s} {p.processors_count:<6d} {streams_str:25s} {p.display_name}")
            print()
        except Exception as e:
            print(f"Error listing pipelines: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.pipeline_action == "get":
        target = args.identifier
        print(f"\n[CLI] Retrieving Pipeline: '{target}'...")
        try:
            detail = engine.get_log_processing_pipeline(target)
            p = detail.summary
            print(f"\n=== PIPELINE: {p.display_name} ===")
            print(f"  ID               : {p.id}")
            print(f"  Name             : {p.name}")
            print(f"  Description      : {p.description}")
            print(f"  Streams          : {', '.join(p.streams)}")
            print(f"  Processors Count : {p.processors_count}")
            print(f"  Bindplane Link   : {p.bindplane_url or 'N/A'}")
            print(f"  Created          : {p.create_time}")
            print(f"  Updated          : {p.update_time}")

            if detail.processors:
                print("\n--- Pipeline Processors & Transforms ---")
                for i, proc in enumerate(detail.processors, 1):
                    proc_type = proc.get("processorType", "UNKNOWN")
                    desc = proc.get("description", "")
                    print(f"  [{i}] Type: {proc_type} ({desc})")
            print()
        except Exception as e:
            print(f"Error fetching pipeline: {e}", file=sys.stderr)
            sys.exit(1)


def run_feed_schema_cli(args):
    engine = make_engine()
    if args.schema_action == "sources":
        limit = args.limit
        print(f"\n[CLI] Listing Feed Source Type Schemas...")
        try:
            batch = engine.list_feed_source_type_schemas(limit=limit)
            print(f"\n=== FEED SOURCE TYPES (Showing {len(batch.source_types)} of {batch.total_count}) ===")
            print(f"  {'SOURCE TYPE':28s} {'DISPLAY NAME':35s} {'DESCRIPTION'}")
            print("  " + "-" * 100)
            for s in batch.source_types:
                desc = s.description.replace("\n", " ")[:35]
                print(f"  {s.feed_source_type:28s} {s.display_name:35s} {desc}")
            print()
        except Exception as e:
            print(f"Error listing feed source schemas: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.schema_action == "log-types":
        source_type = args.source_type
        limit = args.limit
        include_field_schemas = args.include_field_schemas
        print(f"\n[CLI] Listing Log Type Schemas for Source: '{source_type}'...")
        try:
            batch = engine.list_feed_log_type_schemas(
                feed_source_type=source_type,
                limit=limit,
                include_field_schemas=include_field_schemas,
            )
            print(f"\n=== LOG TYPES FOR {batch.feed_source_type} (Showing {len(batch.log_types)} of {batch.total_count}) ===")
            print(f"  {'LOG TYPE':28s} {'FIELDS':8s} {'DISPLAY NAME'}")
            print("  " + "-" * 80)
            for lt in batch.log_types:
                print(f"  {lt.log_type:28s} {lt.details_field_schemas_count:<8d} {lt.display_name}")
            print()
        except Exception as e:
            print(f"Error listing log type schemas: {e}", file=sys.stderr)
            sys.exit(1)


def run_parser_cli(args):
    engine = make_engine()
    if args.parser_action == "list":
        query = args.query
        log_type = args.log_type
        creator = args.creator
        state = args.state
        limit = args.limit

        print(f"\n[CLI] Searching SIEM Parsers (log_type='{log_type}', creator='{creator}', state='{state}', query='{query}')...")
        try:
            batch = engine.search_parsers(
                log_type=log_type,
                creator=creator,
                state=state,
                query=query,
                limit=limit,
            )
            print(f"\n=== SIEM PARSERS (Showing {len(batch.parsers)} of {batch.total_count}) ===")
            if not batch.parsers:
                print("  No parsers matched search criteria.")
            else:
                print(f"  {'LOG TYPE':28s} {'STATE':10s} {'CREATOR':10s} {'VERSION':10s} {'PARSER ID'}")
                print("  " + "-" * 90)
                for p in batch.parsers:
                    print(f"  {p.log_type:28s} {p.state:10s} {p.creator_source:10s} {p.version:10s} {p.id}")
            print()
        except Exception as e:
            print(f"Error listing parsers: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.parser_action == "get":
        log_type = args.log_type
        parser_id = args.parser_id
        show_cbn = args.show_cbn

        target_desc = f"{log_type}/{parser_id}" if parser_id else f"{log_type} (active/latest)"
        print(f"\n[CLI] Retrieving Parser: '{target_desc}'...")
        try:
            detail = engine.get_parser(log_type=log_type, parser_id=parser_id)
            p = detail.summary
            print(f"\n=== PARSER: {p.log_type} ===")
            print(f"  ID             : {p.id}")
            print(f"  Name           : {p.name}")
            print(f"  Log Type       : {p.log_type}")
            print(f"  Creator        : {p.creator_source}")
            print(f"  Type           : {p.type}")
            print(f"  State          : {p.state}")
            print(f"  Release Stage  : {p.release_stage}")
            print(f"  Version        : {p.version}")
            print(f"  Latest Version : {p.latest_version}")
            print(f"  Rollback Avail : {p.rollback_available}")
            print(f"  Created At     : {p.create_time}")

            if detail.cbn_code:
                print(f"\n--- Decoded Logstash CBN Filter Code ({len(detail.cbn_code)} chars) ---")
                if show_cbn:
                    print(detail.cbn_code)
                else:
                    lines = detail.cbn_code.strip().split("\n")
                    preview = "\n".join(lines[:12])
                    print(preview)
                    if len(lines) > 12:
                        print(f"  [... {len(lines) - 12} additional lines hidden. Use --show-cbn to view full definition ...]")
            elif detail.cbn_raw:
                print(f"\n  CBN Raw Size   : {len(detail.cbn_raw)} base64 chars")
            print()
        except Exception as e:
            print(f"Error retrieving parser: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.parser_action == "log-types":
        query = args.query
        limit = args.limit
        print(f"\n[CLI] Listing Ingestion Log Types Catalog (query='{query}')...")
        try:
            batch = engine.list_log_types(query=query, limit=limit)
            print(f"\n=== LOG TYPES CATALOG (Showing {len(batch.log_types)} of {batch.total_count}) ===")
            print(f"  {'LOG TYPE ID':32s} {'DISPLAY NAME'}")
            print("  " + "-" * 75)
            for lt in batch.log_types:
                print(f"  {lt.id:32s} {lt.display_name}")
            print()
        except Exception as e:
            print(f"Error listing log types: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.parser_action == "extensions":
        query = args.query
        log_type = args.log_type
        limit = args.limit
        print(f"\n[CLI] Searching Parser Extensions (log_type='{log_type}', query='{query}')...")
        try:
            batch = engine.search_parser_extensions(log_type=log_type, query=query, limit=limit)
            print(f"\n=== PARSER EXTENSIONS (Showing {len(batch.parser_extensions)} of {batch.total_count}) ===")
            if not batch.parser_extensions:
                print("  No parser extensions found.")
            else:
                print(f"  {'LOG TYPE':28s} {'STATE':10s} {'DYNAMIC':10s} {'SNIPPET':10s} {'EXTENSION ID'}")
                print("  " + "-" * 90)
                for ext in batch.parser_extensions:
                    dyn_str = f"YES ({ext.opted_fields_count})" if ext.has_dynamic_parsing else "NO"
                    snip_str = "YES" if ext.has_cbn_snippet else "NO"
                    print(f"  {ext.log_type:28s} {ext.state:10s} {dyn_str:10s} {snip_str:10s} {ext.id}")
            print()
        except Exception as e:
            print(f"Error searching parser extensions: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.parser_action == "extension-get":
        log_type = args.log_type
        extension_id = args.extension_id
        show_snippet = args.show_snippet
        show_log = args.show_log

        print(f"\n[CLI] Retrieving Parser Extension: '{extension_id}' for log type '{log_type}'...")
        try:
            detail = engine.get_parser_extension(log_type=log_type, extension_id=extension_id)
            ext = detail.summary
            print(f"\n=== PARSER EXTENSION: {ext.log_type} / {ext.id} ===")
            print(f"  ID               : {ext.id}")
            print(f"  Log Type         : {ext.log_type}")
            print(f"  State            : {ext.state}")
            print(f"  Created At       : {ext.create_time}")
            print(f"  Last Changed     : {ext.state_last_changed_time}")
            print(f"  Last Live Time   : {ext.last_live_time or 'N/A'}")
            print(f"  Dynamic Parsing  : {ext.has_dynamic_parsing} ({ext.opted_fields_count} opted fields)")
            print(f"  CBN Snippet      : {ext.has_cbn_snippet}")

            if detail.opted_fields:
                print("\n--- Dynamic Parsing Opted Fields ---")
                for f in detail.opted_fields[:10]:
                    path = f.get("path", "")
                    sample = f.get("sampleValue", "")
                    print(f"  - {path:30s}: {sample[:40]}")
                if len(detail.opted_fields) > 10:
                    print(f"  [... {len(detail.opted_fields) - 10} additional opted fields hidden ...]")

            if detail.cbn_snippet:
                print(f"\n--- Decoded Logstash Extension Snippet ---")
                if show_snippet:
                    print(detail.cbn_snippet)
                else:
                    lines = detail.cbn_snippet.strip().split("\n")
                    preview = "\n".join(lines[:8])
                    print(preview)
                    if len(lines) > 8:
                        print(f"  [... {len(lines) - 8} additional snippet lines hidden. Use --show-snippet to view ...]")

            if detail.sample_log:
                print(f"\n--- Decoded Sample Validation Log ---")
                if show_log:
                    print(detail.sample_log)
                else:
                    lines = detail.sample_log.strip().split("\n")
                    preview = "\n".join(lines[:6])
                    print(preview)
                    if len(lines) > 6:
                        print(f"  [... {len(lines) - 6} additional log lines hidden. Use --show-log to view ...]")
            print()
        except Exception as e:
            print(f"Error retrieving parser extension: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.parser_action == "setting":
        log_type = args.log_type
        print(f"\n[CLI] Retrieving Parser Settings for Log Type: '{log_type}'...")
        try:
            setting = engine.get_log_type_setting(log_type=log_type)
            print(f"\n=== PARSER SETTING: {setting.log_type} ===")
            print(f"  Log Type                        : {setting.log_type}")
            print(f"  Autonomous Parsing Extraction   : {setting.autonomous_parsing_extraction_type}")
            if setting.raw_settings:
                print(f"  Raw Config                      : {setting.raw_settings}")
            print()
        except Exception as e:
            print(f"Error retrieving parser setting: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.parser_action in ("extension-create", "extension-activate", "extension-delete"):
        try:
            if args.parser_action == "extension-create":
                with open(args.snippet_file, encoding="utf-8") as fh:
                    snippet = fh.read()
                with open(args.log_file, encoding="utf-8") as fh:
                    sample = fh.read().rstrip("\n")
                extras = []
                for path in args.sample_file:
                    with open(path, encoding="utf-8") as fh:
                        extras.append(fh.read().rstrip("\n"))
                xres = engine.create_parser_extension(
                    args.log_type, snippet, sample, extra_sample_logs=extras or None,
                    validation_skipped=args.skip_validation, dry_run=not args.no_dry_run,
                    wait_for_validation=not args.no_wait, force=args.force)
            elif args.parser_action == "extension-activate":
                xres = engine.activate_parser_extension(args.log_type, args.extension_id, force=args.force)
            else:
                xres = engine.delete_parser_extension(args.log_type, args.extension_id)
        except (ValueError, OSError) as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(2)
        if args.json:
            import json as json_mod
            from dataclasses import asdict

            xrow = asdict(xres)
            xrow.pop("raw", None)
            print(json_mod.dumps(xrow, indent=2, default=str))
            return
        print(f"\n[{xres.action.upper()}] {xres.log_type} extension {xres.extension_id}")
        print(f"     State      : {xres.state or '-'}" + (" (validation skipped)" if xres.validation_skipped else ""))
        if xres.validation_verdict:
            print(f"     Verdict    : {xres.validation_verdict}")
        for err in xres.validation_errors:
            print(f"     Error      : {err}")
        for dr in xres.dry_run_results:
            print(f"     Dry run    : {'ok' if dr.get('ok') else 'FAILED'} ({dr.get('events')} event(s))")
        if xres.archived_extension_ids:
            print(f"     Archived   : {', '.join(xres.archived_extension_ids)}")
        for warning in xres.warnings:
            print(f"     Note       : {warning}")
        print()

    elif args.parser_action in ("create", "copy", "activate", "deactivate", "delete"):
        try:
            if args.parser_action == "create":
                with open(args.file, encoding="utf-8") as fh:
                    code = fh.read()
                samples = []
                for path in args.sample_file:
                    with open(path, encoding="utf-8") as fh:
                        samples.append(fh.read().rstrip("\n"))
                res = engine.create_parser(args.log_type, code, validated_on_empty_logs=not args.no_validate_empty,
                                           wait_for_validation=not args.no_wait, sample_logs=samples or None,
                                           validation_skipped=args.skip_validation)
            elif args.parser_action == "copy":
                res = engine.copy_parser(args.log_type, args.parser_id, confirm_activation=args.yes)
            elif args.parser_action == "activate":
                res = engine.activate_parser(args.log_type, args.parser_id, force=args.force)
            elif args.parser_action == "deactivate":
                res = engine.deactivate_parser(args.log_type, args.parser_id, force=args.force)
            else:
                res = engine.delete_parser(args.log_type, args.parser_id, force=args.force)
        except (ValueError, OSError) as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(2)
        if args.json:
            import json as json_mod
            from dataclasses import asdict

            row = asdict(res)
            row.pop("raw", None)
            print(json_mod.dumps(row, indent=2, default=str))
            return
        print(f"\n[{res.action.upper()}] {res.log_type} parser {res.parser_id}")
        print(f"     Type/State : {res.parser_type or '-'} / {res.state or '-'}")
        if res.validation_stage or res.validation_verdict:
            print(f"     Validation : {res.validation_stage or '-'} / verdict {res.validation_verdict or '-'}")
        for err in res.validation_errors:
            print(f"     Error      : {err}")
        if res.previous_active_parser_ids:
            print(f"     Previously active: {', '.join(res.previous_active_parser_ids)}")
        if res.fallback_parser_id:
            print(f"     Now active (prebuilt): {res.fallback_parser_id}")
        for warning in res.warnings:
            print(f"     Note       : {warning}")
        print()

    elif args.parser_action == "run":
        log_type = args.log_type
        raw_log = args.log_text
        if not raw_log and args.log_file:
            with open(args.log_file, "r", encoding="utf-8") as f:
                raw_log = f.read()
        if not raw_log:
            print("Error: Must provide --log-text or --log-file.", file=sys.stderr)
            sys.exit(1)

        custom_cbn = None
        if args.cbn_file:
            with open(args.cbn_file, "r", encoding="utf-8") as f:
                custom_cbn = f.read()

        print(f"\n[CLI] Running parser for log type: '{log_type}'...")
        try:
            res = engine.run_parser(log_type=log_type, raw_log_text=raw_log, parser_cbn=custom_cbn)
            if args.format == "json":
                import json
                print(json.dumps(res.raw, indent=2))
            else:
                print(f"\n=== PARSER RUN RESULTS ({res.log_type}) ===")
                print(f"  Total Runs  : {res.total_runs}")
                print(f"  Successes   : {res.success_count}")
                print(f"  Errors      : {res.error_count}")
                for idx, entry in enumerate(res.entries, 1):
                    status_str = "SUCCESS" if entry.is_success else "FAILED"
                    print(f"\n  [Run #{idx}] Status: {status_str}")
                    if entry.error_message:
                        print(f"  Error Message : {entry.error_message}")
                    if entry.parsed_events:
                        print(f"  Parsed Events : {len(entry.parsed_events)} event(s) generated")
                        for e_idx, ev in enumerate(entry.parsed_events[:3], 1):
                            meta = ev.get("metadata", {})
                            print(f"    Event {e_idx}: event_type={meta.get('eventType')} product_name={meta.get('productName')}")
                print()
        except Exception as e:
            print(f"Error running parser: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.parser_action == "diagnose-unparsed":
        log_type = args.log_type
        lookback = args.lookback_hours
        limit = args.limit

        print(f"\n[CLI] Diagnosing Unparsed Logs for Log Type: '{log_type}' (lookback={lookback}h, limit={limit})...")
        try:
            batch = engine.diagnose_unparsed_logs(log_type=log_type, lookback_hours=lookback, limit=limit)
            if args.format == "json":
                import json
                out = {
                    "log_type": batch.log_type,
                    "display_name": batch.display_name,
                    "total_unparsed_found": batch.total_unparsed_found,
                    "total_diagnosed": batch.total_diagnosed,
                    "diagnostics": [
                        {
                            "log_id": d.log_id,
                            "error_category": d.error_category,
                            "error_message": d.error_message,
                            "raw_log_preview": d.raw_log_preview,
                            "parser_id": d.parser_id,
                            "parser_version": d.parser_version,
                            "parser_creator": d.parser_creator,
                        }
                        for d in batch.diagnostics
                    ],
                }
                print(json.dumps(out, indent=2))
            else:
                p_info = f"{batch.active_parser_summary.id} ({batch.active_parser_summary.creator_source})" if batch.active_parser_summary else "N/A"
                print(f"\n=== UNPARSED LOGS DIAGNOSTIC REPORT: {batch.log_type} ===")
                print(f"  Catalog Name         : {batch.display_name}")
                print(f"  Active Parser        : {p_info}")
                print(f"  Total Unparsed Found : {batch.total_unparsed_found}")
                print(f"  Sample Diagnosed     : {batch.total_diagnosed}")

                if not batch.diagnostics:
                    print("\n  [✓] No unparsed logs found in specified lookback window.")
                else:
                    print("\n" + "=" * 90)
                    for idx, diag in enumerate(batch.diagnostics, 1):
                        print(f"  [Diagnostic #{idx}]")
                        print(f"  Log ID         : {diag.log_id}")
                        print(f"  Error Category : {diag.error_category}")
                        print(f"  Parser Used    : {diag.parser_id} (version: {diag.parser_version}, creator: {diag.parser_creator})")
                        print(f"  Error Message  : {diag.error_message}")
                        print(f"  Raw Log Snippet: {diag.raw_log_preview[:150]}...")
                        print("  " + "-" * 88)
                print()
        except Exception as e:
            print(f"Error diagnosing unparsed logs: {e}", file=sys.stderr)
            sys.exit(1)


def add_forwarder_parser(subparsers):
    fwd = subparsers.add_parser("forwarder", help="List forwarders (read-only; forwarders reach end of life Jan 2027)")
    sub = fwd.add_subparsers(dest="forwarder_action", required=True)
    lst = sub.add_parser("list", help="List forwarders")
    lst.add_argument("--json", action="store_true", help="Print as JSON")
    get = sub.add_parser("get", help="Show one forwarder")
    get.add_argument("forwarder_id", help="Forwarder ID or resource name")
    get.add_argument("--json", action="store_true", help="Print as JSON")


def run_forwarder_cli(args):
    from dataclasses import asdict

    engine = make_engine()
    if args.forwarder_action == "list":
        items = engine.list_forwarders()
        if args.json:
            print(json.dumps([asdict(f) for f in items], indent=2, default=str))
            return
        print(f"Forwarders: {len(items)} (read-only; the forwarder component reaches end of life on 2027-01-01)")
        for f in items:
            print(f"  {f.forwarder_id} | {f.display_name or '-'} | {f.state or '-'}")
    else:
        f = engine.get_forwarder(args.forwarder_id)
        print(json.dumps(asdict(f), indent=2, default=str) if args.json else
              f"{f.forwarder_id} | {f.display_name or '-'} | {f.state or '-'} | created {f.create_time or '-'}")


def add_import_parser(subparsers):
    imp = subparsers.add_parser("import", help="Import raw logs or UDM events (permanent; evaluated by detection rules)")
    sub = imp.add_subparsers(dest="import_action", required=True)
    logs = sub.add_parser("logs", help="Import raw log lines for one log type")
    logs.add_argument("log_type", help="Log type, e.g. BRO_JSON")
    logs.add_argument("file", help="File with one log entry per line, or - for stdin")
    logs.add_argument("--forwarder", help="Existing forwarder ID or display name (optional; never created)")
    logs.add_argument("--namespace", help="Environment namespace")
    logs.add_argument("--label", action="append", default=[], help="Label as KEY=VALUE (repeatable)")
    logs.add_argument("--verify-marker", help="String present in every line; poll raw log search until found")
    logs.add_argument("--verify-timeout", type=float, default=600.0, help="Seconds to wait when verifying")
    logs.add_argument("--yes", action="store_true", help="Confirm the import")
    logs.add_argument("--json", action="store_true", help="Print the result as JSON")
    udm = sub.add_parser("udm", help="Import UDM events from a JSON file (a list of events)")
    udm.add_argument("file", help="JSON file containing a list of UDM events, or - for stdin")
    udm.add_argument("--verify-query", help="UDM search that matches exactly these events")
    udm.add_argument("--verify-timeout", type=float, default=600.0, help="Seconds to wait when verifying")
    udm.add_argument("--yes", action="store_true", help="Confirm the import")
    udm.add_argument("--json", action="store_true", help="Print the result as JSON")


def run_import_cli(args):
    from dataclasses import asdict

    engine = make_engine()
    text = sys.stdin.read() if args.file == "-" else open(args.file, encoding="utf-8").read()
    try:
        if args.import_action == "logs":
            labels = {}
            for item in args.label:
                if "=" not in item:
                    print(f"Error: --label must be KEY=VALUE, got {item!r}", file=sys.stderr)
                    sys.exit(2)
                k, v = item.split("=", 1)
                labels[k.strip()] = v
            lines = [ln for ln in text.splitlines() if ln.strip()]
            res = engine.import_logs(args.log_type, lines, forwarder=args.forwarder, namespace=args.namespace,
                                     labels=labels or None, confirm=args.yes, verify_marker=args.verify_marker,
                                     verify_timeout_s=args.verify_timeout)
        else:
            events = json.loads(text)
            if isinstance(events, dict):
                events = [events]
            res = engine.import_udm_events(events, confirm=args.yes, verify_query=args.verify_query,
                                           verify_timeout_s=args.verify_timeout)
    except ValueError as ex:
        print(f"Error: {ex}", file=sys.stderr)
        sys.exit(1)
    if args.json:
        print(json.dumps(asdict(res), indent=2, default=str))
    else:
        where = f" as {res.log_type}" if res.log_type else ""
        print(f"Imported {res.count} {'log entries' if res.kind == 'logs' else 'UDM events'}{where} in {res.batches} request(s)")
        if res.forwarder:
            print(f"Forwarder: {res.forwarder}")
        if res.verified is not None:
            print(f"Verified: {res.verified} ({res.found} found in {res.verify_seconds}s)")
    for w in res.warnings:
        print(f"Warning: {w}", file=sys.stderr)
    if res.verified is False:
        sys.exit(1)

