"""CLI commands: UDM search, stats, aggregation, field values, translation, events, entities, IOCs, raw logs."""

import argparse
import signal
import sys
import time
from datetime import datetime, timedelta, timezone



from secops_engine_sdk.engine import LifecycleState, SearchBatchResult, SearchRequest, SearchSession

from secops_engine_sdk.clients.cli._common import make_engine


def add_search_parser(subparsers):
    # Search command
    search_parser = subparsers.add_parser("search", help="Execute UDM Search workflow")
    search_parser.add_argument("--query", "-q", required=True, help="UDM Query expression")
    search_parser.add_argument("--start", help="Start timestamp ISO8601 (default: 24h ago)")
    search_parser.add_argument("--end", help="End timestamp ISO8601 (default: now)")
    search_parser.add_argument("--limit", type=int, default=10000, help="Max events limit")
    search_parser.add_argument("--batch-size", type=int, default=2000, help="Batch size per fetch")


def add_search_stats_parser(subparsers):
    # UDM Stats Search command
    stats_parser = subparsers.add_parser(
        "search-stats",
        aliases=["stats-search"],
        formatter_class=argparse.RawDescriptionHelpFormatter,
        help="Execute UDM Stats Search (Aggregation, Analytics & Metrics)",
        description="""Execute analytical UDM aggregation queries using match/outcome syntax.

Stats queries use match/outcome syntax (different from UDM search):
  - match:   defines grouping variables (e.g. match: $logType)
  - outcome: defines aggregation functions (count, sum, min, max, avg, count_distinct)
  - order:   (optional) sort outcome metric (e.g. order: $total desc)
  - limit:   (optional) group limit (e.g. limit: 10)

Canonical Examples:
  1. UDM Events by Log Type:
     secops.py search-stats -q 'metadata.base_labels.namespaces = "SDL" metadata.log_type = $logType match: $logType outcome: $total = count(metadata.id) order: $total desc limit: 10'

  2. UDM Entity Graph Distribution:
     secops.py search-stats -q 'graph.metadata.entity_type = $et match: $et outcome: $total = count(graph.metadata.product_entity_id) order: $total desc limit: 10'

  3. Detection Alerts by Rule Name:
     secops.py search-stats -q 'detection.detection.rule_name = $rn match: $rn outcome: $total = count(detection.id) order: $total desc limit: 10'

  4. Event Type Distribution (CSV format):
     secops.py search-stats -q 'metadata.event_type = $et match: $et outcome: $total = count(metadata.id)' --format csv

See docs/UDM_STATS_SYNTAX.md for the complete query language reference and documentation.""",
    )
    stats_parser.add_argument(
        "--query",
        "-q",
        required=True,
        help="UDM Stats query with match/outcome aggregation (e.g. 'metadata.event_type = $et match: $et outcome: $total = count(metadata.id)')",
    )
    stats_parser.add_argument("--start", help="Start timestamp ISO8601 (default: 24h ago)")
    stats_parser.add_argument("--end", help="End timestamp ISO8601 (default: now)")
    stats_parser.add_argument("--limit", type=int, default=10000, help="Max events limit (default: 10000)")
    stats_parser.add_argument("--format", "-f", choices=["table", "json", "csv"], default="table", help="Output format (default: table)")
    stats_parser.add_argument("--dedup", action="store_true", help="Deduplicate identical rows in the result set")
    stats_parser.add_argument("--case-sensitive", action="store_true", help="Perform case-sensitive matching")


def add_search_aggregate_parser(subparsers):
    # Bounded UDM aggregation (dashboard SQL)
    agg_parser = subparsers.add_parser(
        "search-aggregate",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        help="Count UDM events by 0-2 allow-listed fields and an optional hour/day bucket",
        description="""Count UDM events in one synchronous dashboard SQL query.

Examples:
  secops.py search-aggregate --group-by metadata.log_type --bucket hour --hours 24
  secops.py search-aggregate --group-by principal.hostname --group-by metadata.event_type \\
      --filter 'metadata.log_type = "WINEVTLOG"' --limit 50

Filter grammar: field = "value" (also !=, <, <=, >, >=), AND / OR / NOT, parentheses,
over the allow-listed fields only. Bounds: --hours <= 168, --limit <= 2000, <= 2 --group-by.""",
    )
    agg_parser.add_argument("--filter", default="", help='Restricted UDM predicate, e.g. \'metadata.event_type = "NETWORK_CONNECTION"\'')
    agg_parser.add_argument("--group-by", action="append", help="Allow-listed UDM field (repeatable, max 2; default metadata.log_type)")
    agg_parser.add_argument("--no-group", action="store_true", help="Single total (no group-by field)")
    agg_parser.add_argument("--bucket", choices=["hour", "day"], help="UTC time bucket")
    agg_parser.add_argument("--hours", type=int, default=24, help="Lookback window in hours (default: 24, max 168)")
    agg_parser.add_argument("--limit", type=int, default=500, help="Max rows (default: 500, max 2000)")
    agg_parser.add_argument("--distinct", help="Count distinct values of this scalar field instead of events")
    agg_parser.add_argument("--json", action="store_true", help="Output raw JSON")
    agg_parser.add_argument("--show-query", action="store_true", help="Print the generated SQL")


def add_field_values_parser(subparsers):
    fv_parser = subparsers.add_parser("field-values", help="Find UDM field paths whose recent values match text (autocomplete)")
    fv_parser.add_argument("query", help="Text fragment to match")
    fv_parser.add_argument("--limit", type=int, default=20, help="Page size (default: 20)")
    fv_parser.add_argument("--json", action="store_true", help="Output raw JSON")


def add_translate_parser(subparsers):
    tr_parser = subparsers.add_parser("translate", help="Translate natural language into a UDM search query (does not run it)")
    tr_parser.add_argument("text", help="Natural-language question")
    tr_parser.add_argument("--json", action="store_true", help="Output raw JSON")


def add_investigate_parser(subparsers):
    # Investigate command
    inv_parser = subparsers.add_parser("investigate", help="Investigate a specific SecOps event and view Raw Log")
    inv_parser.add_argument("--event-id", "-id", required=True, help="Event ID (Base64 string)")
    inv_parser.add_argument("--token", help="Optional Event Log Token for raw log lookup")
    inv_parser.add_argument("--raw-log", action="store_true", help="Fetch and display decoded verbatim Raw Log")


def add_entity_search_parser(subparsers):
    # Entity Search command
    entity_parser = subparsers.add_parser("entity-search", help="Execute canonical entity pivot search")
    entity_parser.add_argument("--type", "-t", required=True, choices=["IP", "HOSTNAME", "USER", "SHA256", "DOMAIN"], help="Entity Type")
    entity_parser.add_argument("--value", "-v", required=True, help="Entity Value")
    entity_parser.add_argument("--start", help="Start timestamp ISO8601 (default: 24h ago)")
    entity_parser.add_argument("--end", help="End timestamp ISO8601 (default: now)")
    entity_parser.add_argument("--limit", type=int, default=1000, help="Max events limit")


def add_refine_parser(subparsers):
    # Refine Search command
    refine_parser = subparsers.add_parser("refine", help="Refine an existing query with field filters")
    refine_parser.add_argument("--base-query", "-q", required=True, help="Base UDM Query")
    refine_parser.add_argument("--include", "-i", action="append", default=[], help="Include field filter in format: field=value")
    refine_parser.add_argument("--exclude", "-e", action="append", default=[], help="Exclude field filter in format: field=value")
    refine_parser.add_argument("--start", help="Start timestamp ISO8601 (default: 24h ago)")
    refine_parser.add_argument("--end", help="End timestamp ISO8601 (default: now)")
    refine_parser.add_argument("--limit", type=int, default=1000, help="Max events limit")


def add_logs_parser(subparsers):
    # Raw Logs command
    logs_cmd = subparsers.add_parser("logs", help="Raw log search, source discovery, and query syntax validation")
    logs_sub = logs_cmd.add_subparsers(dest="logs_action", required=True)

    logs_sources = logs_sub.add_parser("sources", help="Query available product log sources and ingested data volumes")
    logs_sources.add_argument("--hours", type=int, default=24, help="Evaluation window lookback in hours (default: 24)")
    logs_sources.add_argument("--start", help="Start timestamp ISO8601")
    logs_sources.add_argument("--end", help="End timestamp ISO8601")
    logs_sources.add_argument("--limit", type=int, default=50, help="Display limit (default: 50)")

    logs_val = logs_sub.add_parser("validate", help="Validate raw log query syntax")
    logs_val.add_argument("query", help="Raw log query expression")

    logs_search = logs_sub.add_parser("search", help="Search unparsed or unnormalized raw logs")
    logs_search.add_argument("query", help="Raw log query expression (e.g. 'raw = /.*/ parsed = false')")
    logs_search.add_argument("--hours", type=int, default=24, help="Lookback window in hours (default: 24)")
    logs_search.add_argument("--start", help="Start timestamp ISO8601")
    logs_search.add_argument("--end", help="End timestamp ISO8601")
    logs_search.add_argument("--sources", "-s", nargs="*", default=None, help="Optional log types / sources filter")
    logs_search.add_argument("--limit", type=int, default=50, help="Max results to display (default: 50)")


def add_entity_parser(subparsers):
    # Entity command group
    entity_grp = subparsers.add_parser("entity", help="Search UDM Entity Graph, summarize entities, and run composite investigations")
    entity_sub = entity_grp.add_subparsers(dest="entity_action", required=True)

    ent_search = entity_sub.add_parser("search", help="Search UDM entity graph (graph.entity.*)")
    ent_search.add_argument("indicator", help="Entity indicator or value (e.g. hash, IP, user)")
    ent_search.add_argument("--field", "-f", help="Explicit entity graph field (e.g. file.sha256, ip, hostname)")
    ent_search.add_argument("--start", help="Start timestamp ISO8601")
    ent_search.add_argument("--end", help="End timestamp ISO8601")
    ent_search.add_argument("--limit", type=int, default=100, help="Results limit (default: 100)")

    ent_summary = entity_sub.add_parser("summarize", help="Get entity summary, timeline intervals, and prevalence")
    ent_summary.add_argument("entity_id", help="Entity identifier or URI")
    ent_summary.add_argument("--start", help="Start timestamp ISO8601")
    ent_summary.add_argument("--end", help="End timestamp ISO8601")

    ent_inv = entity_sub.add_parser("investigate", help="Run multi-engine cross-correlation for an indicator")
    ent_inv.add_argument("indicator", help="Indicator (IP, hash, email, hostname, domain, user)")
    ent_inv.add_argument("--start", help="Start timestamp ISO8601")
    ent_inv.add_argument("--end", help="End timestamp ISO8601")
    ent_inv.add_argument("--limit", type=int, default=50, help="Max events per search")


def add_ioc_parser(subparsers):
    # IoC command group
    ioc_grp = subparsers.add_parser("ioc", help="Search enterprise-wide IoC matches and Mandiant threat intel")
    ioc_sub = ioc_grp.add_subparsers(dest="ioc_action", required=True)

    ioc_search = ioc_sub.add_parser("search", help="Search enterprise-wide IoCs")
    ioc_search.add_argument("value", help="IoC value (hash, IP, domain, etc.)")
    ioc_search.add_argument("--type", "-t", help="Explicit IoC valueType (e.g. HASH_SHA256, HASH_MD5, ASSET_IP_ADDRESS, DOMAIN_NAME)")


def run_entity_search_cli(args):
    now = datetime.now(timezone.utc)
    end_time = args.end or now.strftime("%Y-%m-%dT%H:%M:%SZ")
    start_time = args.start or (now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")

    from secops_engine_sdk.engine import EntityType
    entity_type = EntityType(args.type)
    engine = make_engine()

    print(f"\n[CLI] Starting Canonical Entity Search for {entity_type.value}: '{args.value}'...")

    def on_batch(batch, session):
        print(f" [➜] Batch received: {batch.batch_count} events (Total: {session.received_count})")

    session = engine.search_from_entity(
        entity_type=entity_type,
        entity_value=args.value,
        start_time=start_time,
        end_time=end_time,
        receive_limit=args.limit,
        on_batch=on_batch,
    )

    print("\n--- Entity Search Summary ---")
    print(f"Session ID    : {session.session_id}")
    print(f"Query Run     : {session.request.query}")
    print(f"Total Matches : {session.received_count}")
    print(f"Lifecycle     : {session.lifecycle.value}")


def run_entity_cli(args):
    now = datetime.now(timezone.utc)
    end_time = args.end or now.strftime("%Y-%m-%dT%H:%M:%SZ")
    start_time = args.start or (now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    engine = make_engine()

    if args.entity_action == "search":
        print(f"\n[CLI] Searching UDM Entity Graph for '{args.indicator}'...")
        def on_batch(batch, session):
            print(f" [➜] Batch: {batch.batch_count} entity records (Total: {session.received_count})")

        session = engine.search_entity_graph(
            indicator_or_field=args.field or args.indicator,
            value=args.indicator if args.field else None,
            start_time=start_time,
            end_time=end_time,
            receive_limit=args.limit,
            on_batch=on_batch,
        )
        print("\n--- Entity Graph Search Summary ---")
        print(f"Session ID    : {session.session_id}")
        print(f"Query Run     : {session.request.query}")
        print(f"Total Matches : {session.received_count}")
        print(f"Lifecycle     : {session.lifecycle.value}")

    elif args.entity_action == "summarize":
        print(f"\n[CLI] Retrieving Entity Profile Summary for: {args.entity_id}")
        summary = engine.summarize_entity(
            entity_id=args.entity_id,
            start_time=args.start,
            end_time=args.end,
        )
        print("\n--- Entity Profile Summary ---")
        print(f"Entity ID     : {summary.entity_id}")
        print(f"Entity Type   : {summary.entity_type}")
        print(f"Timeline Span : {len(summary.timeline)} intervals")
        print(f"First Seen    : {summary.first_seen or '-'}")
        print(f"Last Seen     : {summary.last_seen or '-'}")
        if summary.prevalence:
            print(f"Prevalence    : {summary.prevalence}")
        if summary.prevalence_timeline:
            points = ", ".join(f"{p.get('prevalenceTime', '?')[:10]}={p.get('count')}" for p in summary.prevalence_timeline)
            print(f"Prevalence    : {points}")
        if summary.file_metadata:
            print(f"File Metadata : {summary.file_metadata}")

    elif args.entity_action == "investigate":
        print(f"\n[CLI] Initiating Multi-Engine Investigation for indicator: '{args.indicator}'...")
        report = engine.investigate_entity(
            indicator=args.indicator,
            start_time=start_time,
            end_time=end_time,
            max_events=args.limit,
        )
        print("\n--- Unified Entity Investigation Report ---")
        print(f"Indicator     : {report.indicator}")
        print(f"Detected Type : {report.detected_type} (Category: {report.category})")
        print(f"Entity Graph  : {report.entity_graph_events_count} matches")
        print(f"UDM Events    : {report.udm_events_count} events")
        print(f"IoC Matches   : {report.enterprise_iocs_count} threat intel hits")
        print(f"SOAR Cases    : {report.related_cases_count} correlated cases")
        if report.ioc_matches:
            print("\nThreat Intel Sources:")
            for m in report.ioc_matches[:5]:
                print(f"  - Sources: {', '.join(m.sources)} | Categories: {', '.join(m.categories)}")


def run_ioc_cli(args):
    now = datetime.now(timezone.utc)
    end_time = args.end or now.strftime("%Y-%m-%dT%H:%M:%SZ")
    start_time = args.start or (now - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    engine = make_engine()

    if args.ioc_action == "search":
        print(f"\n[CLI] Searching Enterprise IoCs for: '{args.value}'...")
        batch = engine.search_enterprise_iocs(
            value=args.value,
            value_type=args.type,
            start_time=start_time,
            end_time=end_time,
            max_matches=args.limit,
        )
        print("\n--- Enterprise IoC Results ---")
        print(f"Searched Value : {batch.searched_value}")
        print(f"Value Type     : {batch.value_type}")
        print(f"Total Matches  : {batch.total_count}")
        for idx, m in enumerate(batch.matches[:10], 1):
            print(f"\nMatch #{idx}:")
            print(f"  Sources      : {', '.join(m.sources)}")
            print(f"  Categories   : {', '.join(m.categories)}")
            if m.artifact_indicator:
                print(f"  Artifact     : {m.artifact_indicator}")
            if m.asset_indicators:
                print(f"  Asset Count  : {len(m.asset_indicators)}")


def run_refine_cli(args):
    now = datetime.now(timezone.utc)
    end_time = args.end or now.strftime("%Y-%m-%dT%H:%M:%SZ")
    start_time = args.start or (now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")

    from secops_engine_sdk.engine import FieldFilter, FilterOperator
    filters = []
    for inc in args.include:
        if "=" in inc:
            k, v = inc.split("=", 1)
            filters.append(FieldFilter(field_path=k.strip(), operator=FilterOperator.EQUALS, value=v.strip()))
    for exc in args.exclude:
        if "=" in exc:
            k, v = exc.split("=", 1)
            filters.append(FieldFilter(field_path=k.strip(), operator=FilterOperator.NOT_EQUALS, value=v.strip()))

    engine = make_engine()
    print(f"\n[CLI] Executing Refined Search based on: '{args.base_query}' with {len(filters)} filter(s)...")

    def on_batch(batch, session):
        print(f" [➜] Batch received: {batch.batch_count} events (Total: {session.received_count})")

    session = engine.refine_search(
        base=args.base_query,
        filters=filters,
        start_time=start_time,
        end_time=end_time,
        receive_limit=args.limit,
        on_batch=on_batch,
    )

    print("\n--- Refined Search Summary ---")
    print(f"Session ID    : {session.session_id}")
    print(f"Query Run     : {session.request.query}")
    print(f"Total Matches : {session.received_count}")
    print(f"Lifecycle     : {session.lifecycle.value}")


def run_logs_cli(args):
    engine = make_engine()
    if args.logs_action == "sources":
        hours = getattr(args, "hours", 24)
        start = getattr(args, "start", None)
        end = getattr(args, "end", None)
        limit = getattr(args, "limit", 50)
        print(f"\n[CLI] Querying Available Product Log Sources (lookback={hours}h)...")
        try:
            batch = engine.query_product_source_stats(start_time=start, end_time=end, lookback_hours=hours)
            print(f"\n=== PRODUCT LOG SOURCES ({len(batch.stats)} discovered between {batch.start_time} and {batch.end_time}) ===")
            if not batch.stats:
                print("  No product log sources found.")
            else:
                print(f"  {'PRODUCT LOG SOURCE':45s} {'DATA VOLUME (BYTES)':20s} {'VOLUME (MB)'}")
                print("  " + "-" * 75)
                for s in batch.stats[:limit]:
                    mb = s.data_size_bytes / (1024 * 1024)
                    print(f"  {s.product_source:45s} {s.data_size_bytes:<20d} {mb:10.2f} MB")
                if len(batch.stats) > limit:
                    print(f"  ... and {len(batch.stats) - limit} more sources. Use --limit to display more.")
            print()
        except Exception as e:
            print(f"Error querying product log sources: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.logs_action == "validate":
        query = args.query
        print(f"\n[CLI] Validating Raw Log Query: '{query}'...")
        try:
            res = engine.validate_raw_log_query(query)
            if res.is_valid:
                print(f"  [VALID] Query syntax is valid! Query type: {res.query_type}")
            else:
                print(f"  [INVALID] Query syntax error: {res.error_message}")
            print()
        except Exception as e:
            print(f"Error validating query: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.logs_action == "search":
        query = args.query
        hours = getattr(args, "hours", 24)
        start = getattr(args, "start", None)
        end = getattr(args, "end", None)
        sources = getattr(args, "sources", None)
        limit = getattr(args, "limit", 50)
        sources_str = f", sources={sources}" if sources else ""
        print(f"\n[CLI] Searching Raw Logs (query='{query}', lookback={hours}h{sources_str})...")
        try:
            result = engine.search_raw_logs(
                query=query,
                start_time=start,
                end_time=end,
                lookback_hours=hours,
                log_types=sources,
                page_size=limit,
            )
            if result.query_rewritten:
                print(f"  Note: bare term sent as {result.query}")
            print(f"\n=== RAW LOG SEARCH RESULTS ({len(result.matches)} matches, progress={result.progress}%) ===")
            if not result.matches:
                print("  No raw logs matched query criteria.")
            else:
                for idx, m in enumerate(result.matches[:limit], 1):
                    print(f"[{idx}] ID: {m.id} | Log Type: {m.log_type or 'Unknown'} | Ingestion: {m.ingestion_time or 'N/A'}")
                    print(f"    Snippet: {m.snippet[:200]}" if m.snippet else f"    Event  : {m.summary[:200] or '-'}")
                    print()
                if len(result.matches) > limit:
                    print(f"  ... showing top {limit} matches.")
            print()
        except Exception as e:
            print(f"Error searching raw logs: {e}", file=sys.stderr)
            sys.exit(1)


def run_investigate_cli(args):





    engine = make_engine()
    print(f"\n[CLI] Investigating Event ID: {args.event_id}")

    try:
        investigation = engine.investigate_event(
            event_ref=args.event_id,
            eager_load_raw_log=args.raw_log,
        )
        print("\n--- Event Metadata ---")
        metadata = investigation.event.get("metadata", {})
        for k, v in metadata.items():
            if not isinstance(v, (dict, list)):
                print(f"  {k:20s}: {v}")

        print("\n--- Key Entities ---")
        principal = investigation.event.get("principal", {})
        if principal:
            print(f"  Principal Hostname  : {principal.get('hostname', 'N/A')}")
            print(f"  Principal IP        : {principal.get('ip', 'N/A')}")
            print(f"  Principal User      : {principal.get('user', {}).get('userid', 'N/A')}")

        target = investigation.event.get("target", {})
        if target:
            print(f"  Target Hostname     : {target.get('hostname', 'N/A')}")
            print(f"  Target IP           : {target.get('ip', 'N/A')}")
            print(f"  Target User         : {target.get('user', {}).get('userid', 'N/A')}")

        if args.raw_log:
            print("\n--- Raw Log ---")
            raw_log = investigation.load_raw_log()
            print(f"  Source Product      : {raw_log.source_product}")
            print(f"  Log Type            : {raw_log.log_type}")
            print(f"  Ingested Timestamp  : {raw_log.timestamp}")
            print(f"  Raw Size (bytes)    : {raw_log.raw_bytes_size}")
            print("\nVerbatim Log Content:")
            print(raw_log.raw_text[:2000])
            if len(raw_log.raw_text) > 2000:
                print(f"\n[... truncated {len(raw_log.raw_text) - 2000} bytes ...]")

        print("\n--- Provenance ---")
        print(f"  Provider            : {investigation.provenance.provider}")
        print(f"  Workflow ID         : {investigation.provenance.workflow_id}")
        print(f"  Retrieved At        : {investigation.provenance.retrieved_at.isoformat()}")

    except Exception as e:
        print(f"Investigation failed: {e}", file=sys.stderr)
        sys.exit(1)


def run_search_cli(args):
    now = datetime.now(timezone.utc)

    end_time = args.end or now.strftime("%Y-%m-%dT%H:%M:%SZ")
    start_time = args.start or (now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")

    req = SearchRequest(
        query=args.query,
        start_time=start_time,
        end_time=end_time,
        receive_limit=args.limit,
        batch_size=args.batch_size,
    )

    engine = make_engine()

    is_cancelled = False

    def handle_sigint(signum, frame):
        nonlocal is_cancelled
        if not is_cancelled:
            is_cancelled = True
            print("\n[CLI] Cancellation requested (Ctrl+C). Signaling engine...", file=sys.stderr)

    signal.signal(signal.SIGINT, handle_sigint)

    def cancel_token() -> bool:
        return is_cancelled

    last_state = None

    def on_state_change(*args, **kwargs):
        nonlocal last_state
        session = args[-1] if args else kwargs.get("session")
        if not session or not hasattr(session, "lifecycle"):
            return
        if session.lifecycle != last_state:
            last_state = session.lifecycle
            if session.lifecycle == LifecycleState.VALIDATING:
                print("Validating query syntax against Google SecOps...")
            elif session.lifecycle == LifecycleState.STARTING:
                print("Query valid. Starting asynchronous search operation...")
            elif session.lifecycle == LifecycleState.RUNNING:
                print(f"Search started. Session ID: {session.session_id}")
            elif session.lifecycle == LifecycleState.CANCELLING:
                print("Engine cancelling backend operation...")
            elif session.lifecycle == LifecycleState.CANCELLED:
                print(f"Operation cancelled. Events retained: {session.received_count}")
            elif session.lifecycle == LifecycleState.FAILED:
                print(f"Error: {session.error}", file=sys.stderr)

    start_perf = time.time()

    print("\nInitiating Search Session...")

    def on_batch(batch: SearchBatchResult, session: SearchSession):
        s_idx = getattr(batch, "returned_start_index", getattr(batch, "requested_start_index", 1))
        e_idx = getattr(batch, "returned_end_index", getattr(batch, "requested_end_index", 1))
        prov_info = f" (Op: {batch.operation_id[-12:] if batch.operation_id else 'N/A'}, idx: {s_idx}-{e_idx})"
        print(
            f" ➜ Batch received: {batch.batch_count} events "
            f"(Total so far: {session.received_count}){prov_info}"
        )

    session = engine.search_udm(
        request=req,
        on_batch=on_batch,
        on_state_change=on_state_change,
        cancel_token=cancel_token,
    )

    duration = time.time() - start_perf

    print("\n--- Search Execution Summary ---")
    print(f"Session ID    : {session.session_id}")
    print(f"Lifecycle     : {session.lifecycle.value}")
    print(f"Completeness  : {session.completeness.value}")
    print(f"Total Events  : {session.received_count:,}")
    print(f"Duration      : {duration:.2f}s")

    if session.lifecycle == LifecycleState.FAILED:
        sys.exit(1)


def run_search_stats_cli(args):
    now = datetime.now(timezone.utc)
    end_time = args.end or now.strftime("%Y-%m-%dT%H:%M:%SZ")
    start_time = args.start or (now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    out_format = getattr(args, "format", "table")
    dedup = getattr(args, "dedup", False)

    engine = make_engine()

    is_cancelled = False

    def handle_sigint(signum, frame):
        nonlocal is_cancelled
        if not is_cancelled:
            is_cancelled = True
            print("\n[CLI] Cancellation requested (Ctrl+C). Signaling engine...", file=sys.stderr)

    signal.signal(signal.SIGINT, handle_sigint)

    def cancel_token() -> bool:
        return is_cancelled

    last_state = None

    def on_state_change(lifecycle, completeness, session):
        nonlocal last_state
        if lifecycle != last_state:
            last_state = lifecycle
            target_out = sys.stderr if out_format in ("json", "csv") else sys.stdout
            if lifecycle == LifecycleState.VALIDATING:
                print("Validating stats query syntax against Google SecOps...", file=target_out)
            elif lifecycle == LifecycleState.STARTING:
                print("Query valid. Starting asynchronous stats operation...", file=target_out)
            elif lifecycle == LifecycleState.RUNNING:
                print(f"Stats operation started. Session ID: {session.session_id}", file=target_out)
            elif lifecycle == LifecycleState.CANCELLING:
                print("Engine cancelling backend operation...", file=target_out)
            elif lifecycle == LifecycleState.CANCELLED:
                print("Operation cancelled.", file=target_out)
            elif lifecycle == LifecycleState.FAILED:
                print(f"Error: {session.error}", file=sys.stderr)

    start_perf = time.time()
    if out_format == "table":
        print("\nInitiating UDM Stats Search...")
    else:
        print(f"Initiating UDM Stats Search...", file=sys.stderr)

    session = engine.search_udm_stats(
        query=args.query,
        start_time=start_time,
        end_time=end_time,
        max_events=args.limit,
        case_insensitive=not getattr(args, "case_sensitive", False),
        on_state_change=on_state_change,
        cancel_token=cancel_token,
    )

    duration = time.time() - start_perf

    if session.lifecycle == LifecycleState.FAILED:
        print(f"\nStats Search Failed: {session.error}", file=sys.stderr)
        sys.exit(1)

    res = session.result
    if not res or not res.rows:
        target_out = sys.stderr if out_format in ("json", "csv") else sys.stdout
        print("\nNo stats rows returned for the specified time range and query.", file=target_out)
        return

    rows = res.dedup_rows() if dedup else res.rows

    if out_format == "json":
        import json

        payload = {
            "query": args.query,
            "total_results": len(rows),
            "filtered_result_count": res.filtered_result_count,
            "data_query_expression": res.data_query_expression,
            "columns": [
                {
                    "column": c.column,
                    "filterable": c.filterable,
                    "filter_expression": c.filter_expression,
                    "data_type": c.column_metadata.data_type if c.column_metadata else "STRING",
                    "function": c.column_metadata.function_name_used if c.column_metadata else None,
                }
                for c in res.columns
            ],
            "rows": rows,
        }
        print(json.dumps(payload, indent=2, default=str))

    elif out_format == "csv":
        import csv
        import io

        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=res.column_names())
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
        print(buf.getvalue().strip())

    else:  # table format
        try:
            from rich.console import Console
            from rich.table import Table

            console = Console()
            table = Table(
                title=f"UDM Stats Results ({len(rows)} rows)",
                show_header=True,
                header_style="bold magenta",
            )
            for col in res.columns:
                header_title = col.column
                if col.column_metadata and col.column_metadata.function_name_used:
                    header_title = f"{col.column} ({col.column_metadata.function_name_used})"
                table.add_column(
                    header_title, style="dim" if col.column.startswith("_") else "cyan"
                )

            for row in rows:
                table.add_row(*[str(row.get(c.column, "")) for c in res.columns])

            console.print(table)

            if res.aggregations:
                agg_table = Table(
                    title="Field Distribution Aggregations",
                    show_header=True,
                    header_style="bold green",
                )
                agg_table.add_column("Field", style="cyan")
                agg_table.add_column("Events", justify="right")
                agg_table.add_column("Distinct Values", justify="right")
                agg_table.add_column("Top Values", style="dim")
                for agg in res.aggregations:
                    top_vals = ", ".join(
                        f"{v.value} ({v.event_count})" for v in agg.all_values[:3]
                    )
                    agg_table.add_row(
                        agg.field_name,
                        str(agg.event_count),
                        str(agg.value_count),
                        top_vals,
                    )
                console.print(agg_table)

        except ImportError:
            headers = res.column_names()
            print("\t".join(headers))
            print("-" * 40)
            for row in rows:
                print("\t".join(str(row.get(h, "")) for h in headers))

    if out_format == "table":
        print(f"\n--- Stats Execution Summary ---")
        print(f"Session ID    : {session.session_id}")
        print(f"Total Rows    : {len(rows):,}")
        print(f"Duration      : {duration:.2f}s")


def run_search_aggregate_cli(args):
    import json

    engine = make_engine()
    group_by = [] if args.no_group else (args.group_by or ["metadata.log_type"])
    try:
        res = engine.aggregate_udm(
            filter=args.filter,
            group_by=group_by,
            time_bucket=args.bucket,
            lookback_hours=args.hours,
            limit=args.limit,
            metric="count_distinct" if args.distinct else "count",
            distinct_field=args.distinct,
        )
    except ValueError as e:
        print(f"Invalid aggregate request: {e}", file=sys.stderr)
        sys.exit(2)
    except Exception as e:
        print(f"Aggregate query failed: {e}", file=sys.stderr)
        sys.exit(1)
    if args.show_query:
        print(res.query_text, file=sys.stderr)
    if args.json:
        print(json.dumps({
            "dimensions": res.dimensions,
            "rows": [{"dims": r.dims, "bucket": r.bucket.isoformat() if r.bucket else None, "count": r.count} for r in res.rows],
            "truncated": res.truncated,
            "time_window": res.time_window,
            "elapsed_s": res.elapsed_s,
            "api_retries": res.api_retries,
        }, indent=2))
        return
    headers = list(res.dimensions) + (["bucket"] if res.time_bucket else []) + ["count"]
    print("\t".join(headers))
    for r in res.rows:
        cells = [str(r.dims.get(d)) for d in res.dimensions]
        if res.time_bucket:
            cells.append(r.bucket.isoformat() if r.bucket else "")
        cells.append(str(r.count))
        print("\t".join(cells))
    note = " (truncated: more rows exist)" if res.truncated else ""
    print(f"\n{len(res.rows)} rows in {res.elapsed_s:.1f}s{note}")
    if res.api_retries:
        print(f"Throttled/retried {len(res.api_retries)} time(s): {res.api_retries}", file=sys.stderr)


def run_field_values_cli(args):
    import json

    engine = make_engine()
    res = engine.find_udm_field_values(args.query, page_size=args.limit)
    if args.json:
        print(json.dumps([{"field_path": m.field_path, "value": m.value,
                           "ingestion_time": m.ingestion_time.isoformat() if m.ingestion_time else None}
                          for m in res.matches], indent=2))
        return
    for m in res.matches:
        print(f"  {m.field_path:55s} {m.value}")
    if res.has_more:
        print("  (more matches available)")


def run_translate_cli(args):
    import json

    engine = make_engine()
    res = engine.translate_udm_query(args.text)
    if args.json:
        print(json.dumps({"query": res.query,
                          "start_time": res.start_time.isoformat() if res.start_time else None,
                          "end_time": res.end_time.isoformat() if res.end_time else None}, indent=2))
        return
    print(res.query)
    if res.time_range:
        print(f"time range: {res.start_time.isoformat()} .. {res.end_time.isoformat()}")
