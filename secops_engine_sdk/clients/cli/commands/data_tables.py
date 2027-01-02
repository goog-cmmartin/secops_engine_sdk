"""CLI commands: Data tables."""

import json
import sys




from secops_engine_sdk.clients.cli._common import make_engine


def add_data_table_parser(subparsers):
    # Chronicle SIEM Data Tables command
    dt_parser = subparsers.add_parser("data-table", help="Manage Chronicle SIEM Data Tables and row entries")
    dt_sub = dt_parser.add_subparsers(dest="dt_action", required=True)

    dt_list = dt_sub.add_parser("list", help="List Chronicle SIEM Data Tables")
    dt_list.add_argument("--limit", type=int, default=100, help="Results limit (default: 100)")
    dt_list.add_argument("--json", action="store_true", help="Output raw JSON")

    dt_get = dt_sub.add_parser("get", help="Get Data Table schema and metadata")
    dt_get.add_argument("table", help="Name or ID of the Data Table")
    dt_get.add_argument("--json", action="store_true", help="Output raw JSON")

    dt_create = dt_sub.add_parser("create", help="Create a new Data Table")
    dt_create.add_argument("table_id", help="Unique ID for the new Data Table")
    dt_create.add_argument("--display-name", help="Display name for the Data Table")
    dt_create.add_argument("--description", help="Description of the Data Table")
    dt_create.add_argument("--columns", required=True, help="Comma-separated column defs: name:TYPE[:key] e.g. 'user:STRING:key,ip:CIDR'")
    dt_create.add_argument("--ttl", help="Optional row time to live e.g. '168h'")
    dt_create.add_argument("--json", action="store_true", help="Output raw JSON")

    dt_delete = dt_sub.add_parser("delete", help="Delete a Data Table")
    dt_delete.add_argument("table", help="Name or ID of the Data Table to delete")
    dt_delete.add_argument("--force", action="store_true", help="Delete the table even if it still has rows")

    dt_rows = dt_sub.add_parser("rows", help="List rows inside a Data Table")
    dt_rows.add_argument("table", help="Name or ID of the Data Table")
    dt_rows.add_argument("--filter", "-f", help="Filter expression for rows")
    dt_rows.add_argument("--limit", type=int, default=50, help="Results limit (default: 50)")
    dt_rows.add_argument("--json", action="store_true", help="Output raw JSON")

    dt_add_row = dt_sub.add_parser("add-row", help="Add a row of values to a Data Table")
    dt_add_row.add_argument("table", help="Name or ID of the Data Table")
    dt_add_row.add_argument("--values", "-v", required=True, help="Comma-separated row values e.g. 'user@corp.com,192.168.1.1'")
    dt_add_row.add_argument("--json", action="store_true", help="Output raw JSON")

    dt_del_row = dt_sub.add_parser("delete-row", help="Delete a row from a Data Table")
    dt_del_row.add_argument("table", help="Name or ID of the Data Table")
    dt_del_row.add_argument("row_id", help="Row ID or resource path to delete")


def run_data_table_cli(args):
    engine = make_engine()
    action = args.dt_action

    if action == "list":
        print(f"\n[CLI] Listing Chronicle SIEM Data Tables (limit={args.limit})...")
        try:
            res = engine.list_data_tables(page_size=args.limit)
            if getattr(args, "json", False):
                print(json.dumps([t.__dict__ for t in res.data_tables], indent=2, default=str))
                return
            print(f"\n=== CHRONICLE SIEM DATA TABLES ({len(res.data_tables)} tables) ===")
            if not res.data_tables:
                print("  No Data Tables found in tenant.")
            else:
                print(f"  {'ID / NAME':45s} {'DISPLAY NAME':30s} {'COLUMNS':10s} {'TTL':10s}")
                print("  " + "-" * 95)
                for dt in res.data_tables:
                    col_count = str(len(dt.column_info))
                    ttl = dt.row_time_to_live or "-"
                    print(f"  {dt.table_id:45s} {dt.display_name[:28]:30s} {col_count:10s} {ttl:10s}")
            print()
        except Exception as e:
            print(f"Error listing data tables: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "get":
        print(f"\n[CLI] Fetching Data Table: '{args.table}'...")
        try:
            dt = engine.get_data_table(args.table)
            if getattr(args, "json", False):
                print(json.dumps(dt.__dict__, indent=2, default=str))
                return
            print(f"\n=== DATA TABLE: {dt.display_name} ({dt.table_id}) ===")
            print(f"  Name        : {dt.name}")
            print(f"  Table ID    : {dt.table_id}")
            print(f"  Display Name: {dt.display_name}")
            print(f"  Description : {dt.description or '-'}")
            print(f"  TTL         : {dt.row_time_to_live or '-'}")
            print(f"  Created Time: {dt.create_time or '-'}")
            print(f"  Updated Time: {dt.update_time or '-'}")
            print("\n  Columns:")
            for col in dt.column_info:
                key_marker = " [KEY]" if col.is_key_column else ""
                col_name = col.column_name or "-"
                data_type = col.data_type or "UNKNOWN"
                print(f"    - {col_name:25s} {data_type:15s}{key_marker}")
            print()
        except Exception as e:
            print(f"Error fetching data table: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "create":
        print(f"\n[CLI] Creating Data Table '{args.table_id}'...")
        try:
            cols = []
            for col_spec in args.columns.split(","):
                parts = col_spec.strip().split(":")
                col_name = parts[0]
                data_type = parts[1] if len(parts) > 1 else "STRING"
                is_key = len(parts) > 2 and parts[2].lower() in ("key", "true", "1")
                cols.append({
                    "column_name": col_name,
                    "data_type": data_type,
                    "is_key_column": is_key,
                })

            dt = engine.create_data_table(
                table_id=args.table_id,
                display_name=args.display_name,
                description=args.description,
                column_info=cols,
                row_time_to_live=args.ttl,
            )
            if getattr(args, "json", False):
                print(json.dumps(dt.__dict__, indent=2, default=str))
                return
            print(f"\n[+] Successfully created Data Table: {dt.table_id}")
            print(f"  Display Name: {dt.display_name}")
            print(f"  Columns     : {len(dt.column_info)}")
            print()
        except Exception as e:
            print(f"Error creating data table: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "delete":
        print(f"\n[CLI] Deleting Data Table '{args.table}'...")
        try:
            res = engine.delete_data_table(args.table, force=getattr(args, "force", False))
            print(f"[+] Successfully deleted Data Table '{args.table}'")
            print()
        except Exception as e:
            print(f"Error deleting data table: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "rows":
        print(f"\n[CLI] Querying rows in Data Table '{args.table}' (limit={args.limit})...")
        try:
            res = engine.list_data_table_rows(
                table_name_or_id=args.table,
                page_size=args.limit,
                filter_expr=args.filter,
            )
            if getattr(args, "json", False):
                print(json.dumps([r.__dict__ for r in res.rows], indent=2, default=str))
                return
            print(f"\n=== ROWS IN TABLE '{args.table}' ({len(res.rows)} rows) ===")
            if not res.rows:
                print("  No rows found.")
            else:
                for idx, row in enumerate(res.rows, 1):
                    print(f"  [{idx}] Row ID: {row.row_id} (Created: {row.create_time or '-'})")
                    print(f"      Values: {row.values}")
            print()
        except Exception as e:
            print(f"Error querying data table rows: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "add-row":
        print(f"\n[CLI] Adding row to Data Table '{args.table}'...")
        try:
            val_list = [v.strip() for v in args.values.split(",")]
            res = engine.add_data_table_rows(
                table_name_or_id=args.table,
                rows=[{"values": val_list}],
            )
            if getattr(args, "json", False):
                print(json.dumps(res, indent=2, default=str))
                return
            print(f"[+] Successfully added row to '{args.table}'.")
            print()
        except Exception as e:
            print(f"Error adding row to data table: {e}", file=sys.stderr)
            sys.exit(1)

    elif action == "delete-row":
        print(f"\n[CLI] Deleting row '{args.row_id}' from Data Table '{args.table}'...")
        try:
            res = engine.delete_data_table_row(
                table_name_or_id=args.table,
                row_id=args.row_id,
            )
            print(f"[+] Successfully deleted row '{args.row_id}'.")
            print()
        except Exception as e:
            print(f"Error deleting data table row: {e}", file=sys.stderr)
            sys.exit(1)
