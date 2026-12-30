"""CLI commands: Native dashboards."""

import sys




from secops_engine_sdk.clients.cli._common import make_engine


def add_dashboard_parser(subparsers):
    # Dashboards command
    dash_parser = subparsers.add_parser("dashboard", help="Explore native dashboards, inspect chart widgets, and execute statistical telemetry queries")
    dash_sub = dash_parser.add_subparsers(dest="dash_action", required=True)

    dash_list = dash_sub.add_parser("list", help="List and filter native dashboards")
    dash_list.add_argument("query", nargs="?", default="", help="Optional keyword filter")
    dash_list.add_argument("--type", "-t", help="Filter by dashboard type (CUSTOM, DEFAULT)")
    dash_list.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")

    dash_search = dash_sub.add_parser("search", help="Search and filter native dashboards")
    dash_search.add_argument("query", nargs="?", default="", help="Keyword query")
    dash_search.add_argument("--type", "-t", help="Filter by dashboard type")
    dash_search.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")

    dash_get = dash_sub.add_parser("get", help="Get full dashboard details, charts, layout, and queries")
    dash_get.add_argument("identifier", help="Dashboard UUID or display name")
    dash_get.add_argument("--execute-queries", action="store_true", default=False, help="Execute chart queries and display live data tables")

    dash_query = dash_sub.add_parser("query", help="Execute a dashboard widget query against live telemetry")
    dash_query.add_argument("query_id", help="Dashboard Query UUID or resource name")
    dash_query.add_argument("--limit", type=int, default=20, help="Max rows to display (default: 20)")

    dash_val = dash_sub.add_parser("validate", help="Validate statistical / widget query syntax")
    dash_val.add_argument("query_text", help="Query text to validate")
    dash_val.add_argument("--dialect", default="DIALECT_STATS", help="Query dialect (default: DIALECT_STATS)")


def run_dashboard_cli(args):
    engine = make_engine()

    if args.dash_action in ["list", "search"]:
        q_text = getattr(args, "query", "") or None
        d_type = getattr(args, "type", None)
        limit = getattr(args, "limit", 50)

        print(f"\n[CLI] Discovering Google SecOps Native Dashboards (Query: '{q_text or '*'}', Type: {d_type or 'ALL'})...")
        try:
            batch = engine.search_dashboards(query=q_text, dashboard_type=d_type, limit=limit)
            print(f"\nFound {batch.total_count} Native Dashboards (showing {len(batch.dashboards)}):")
            print(f"{'ID':<38} {'TYPE':<10} {'CHARTS':<8} {'DISPLAY NAME'}")
            print("-" * 90)
            for d in batch.dashboards:
                print(f"{d.id:<38} {d.type:<10} {d.charts_count:<8} {d.display_name}")
            print()
        except Exception as e:
            print(f"Error listing dashboards: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.dash_action == "get":
        ident = args.identifier
        print(f"\n[CLI] Deep-inspecting Native Dashboard: '{ident}'...")
        try:
            detail = engine.get_dashboard(ident, include_queries=True)
            s = detail.summary
            print(f"\n=== DASHBOARD: '{s.display_name}' ===")
            print(f" ID            : {s.id}")
            print(f" Resource Name : {s.name}")
            print(f" Type          : {s.type}")
            print(f" Access        : {s.access}")
            print(f" Created By    : {s.create_user_id} ({s.create_time})")
            print(f" Updated       : {s.update_time}")
            print(f" Description   : {s.description or 'N/A'}")
            print(f" Total Charts  : {len(detail.charts)}")

            if detail.charts:
                print("\n--- Member Charts & Widgets ---")
                for i, c in enumerate(detail.charts, 1):
                    layout_str = "N/A"
                    if c.layout:
                        layout_str = f"pos=({c.layout.start_x},{c.layout.start_y}) span=({c.layout.span_x}x{c.layout.span_y})"
                    print(f"\n  [{i}] {c.display_name}")
                    print(f"      Chart ID    : {c.id}")
                    print(f"      Tile Type   : {c.tile_type}")
                    print(f"      Data Sources: {', '.join(c.data_sources) if c.data_sources else 'None'}")
                    print(f"      Layout Grid : {layout_str}")
                    if c.query:
                        q_prev = c.query.query_text.replace("\n", " ").strip()
                        if len(q_prev) > 80:
                            q_prev = q_prev[:77] + "..."
                        print(f"      Query ID    : {c.query.id} (Dialect: {c.query.dialect})")
                        print(f"      Query Logic : {q_prev}")

                        if args.execute_queries:
                            print(f"      [Executing Live Telemetry Query...]")
                            try:
                                q_res = engine.execute_dashboard_query(c.query.name)
                                print(f"      -> Hydrated {q_res.total_rows} rows (Columns: {', '.join(q_res.columns)}):")
                                for r in q_res.rows[:3]:
                                    row_vals = [f"{k}={v}" for k, v in r.items()]
                                    print(f"         • {', '.join(row_vals)}")
                                if q_res.total_rows > 3:
                                    print(f"         ... ({q_res.total_rows - 3} more rows)")
                            except Exception as q_err:
                                print(f"      -> Query Execution Failed: {q_err}")

            print()

        except Exception as e:
            print(f"Error fetching dashboard: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.dash_action == "query":
        query_id = args.query_id
        limit = args.limit
        print(f"\n[CLI] Executing Dashboard Query: '{query_id}'...")
        try:
            q_res = engine.execute_dashboard_query(query_id)
            print(f"\n=== QUERY EXECUTION RESULT ===")
            print(f" Dialect       : {q_res.dialect}")
            print(f" Data Sources  : {', '.join(q_res.data_sources) if q_res.data_sources else 'N/A'}")
            print(f" Time Window   : {q_res.time_window.get('startTime', '')} -> {q_res.time_window.get('endTime', '')}")
            print(f" Total Rows    : {q_res.total_rows}")
            print(f" Columns ({len(q_res.columns)}): {', '.join(q_res.columns)}")

            if q_res.rows:
                print(f"\n--- Tabular Records (showing up to {limit}) ---")
                shown = q_res.rows[:limit]
                # Calculate column widths
                col_widths = {c: len(c) for c in q_res.columns}
                for r in shown:
                    for c in q_res.columns:
                        val_str = str(r.get(c, ""))
                        if len(val_str) > col_widths[c]:
                            col_widths[c] = min(len(val_str), 40)

                header = " | ".join(f"{c:<{col_widths[c]}}" for c in q_res.columns)
                print(header)
                print("-" * len(header))
                for r in shown:
                    line = " | ".join(f"{str(r.get(c, '')):<{col_widths[c]}}" for c in q_res.columns)
                    print(line)
            print()

        except Exception as e:
            print(f"Error executing dashboard query: {e}", file=sys.stderr)
            sys.exit(1)

    elif args.dash_action == "validate":
        q_text = args.query_text
        dialect = args.dialect
        print(f"\n[CLI] Validating Query with Dialect: '{dialect}'...")
        try:
            res = engine.validate_dashboard_query(q_text, dialect=dialect)
            if res.valid:
                print(f"✓ Valid: True (Query Type: {res.raw_query_type})")
            else:
                print(f"✗ Valid: False")
                if res.error_message:
                    print(f"  Error: {res.error_message}")
            print()
        except Exception as e:
            print(f"Error validating query: {e}", file=sys.stderr)
            sys.exit(1)
