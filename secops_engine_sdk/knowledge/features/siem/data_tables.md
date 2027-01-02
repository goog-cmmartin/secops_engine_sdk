---
id: feature.siem.data_tables
title: SIEM data tables
type: feature
platform: secops_siem
sdk_capabilities:
- data_table.list
- data_table.get
- data_table.list_rows
- data_table.create
- data_table.patch
- data_table.delete
- data_table.add_rows
- data_table.delete_row
- data_table.audit_health
mcp_tools:
- list_data_tables
- get_data_table
- list_data_table_rows
- create_data_table
- patch_data_table
- delete_data_table
- add_data_table_rows
- delete_data_table_row
- audit_data_tables
related_concepts:
- concept.detection_lifecycle
status: stable
description: Multi-column data tables used by YARA-L rules and searches - reading and
  changing tables and rows through the SDK, and the health audit that finds empty tables
  referenced by rules.
generated:
  by: jetski/agent
  at: '2027-01-02T06:40:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-data-tables
  resource: https://cloud.google.com/chronicle/docs/investigation/data-tables
  title: Search data tables (Google SecOps documentation)
- id: sdk-mcp-parity
  resource: docs/MCP_PARITY.md
  title: SDK MCP parity notes (reference lists deprecated in favour of data tables)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (data_table.*)
---

# SIEM data tables

## 1. Scope
Data tables are typed, multi-column lookup tables. YARA-L rules and searches reference them
as `%table_name.column`. They replace reference lists, which are deprecated and due to be sunset
in July 2027 (docs/MCP_PARITY.md); the SDK has no reference list capabilities.

On gus-sdl on 2027-01-02 there were 6 data tables. The Cymbal demo tables
`cymbal_asset_criticality` (110 rows) and `cymbal_identity_directory` (97 rows) were each
referenced by 7 rules.

## 2. Capabilities

| Capability | Use | Write |
|---|---|---|
| `data_table.list` | Tables (100 per page, `order_by`) | No |
| `data_table.get` | One table by name or ID: columns, key columns, TTL, row count, rule associations | No |
| `data_table.list_rows` | Rows (50 per page, `filter_expr`) | No |
| `data_table.create` | `table_id`, `display_name`, `description`, `column_info`, `row_time_to_live`, `scope_info` | Yes |
| `data_table.patch` | Description, row TTL or scope | Yes |
| `data_table.delete` | Delete a table | Yes |
| `data_table.add_rows` | Add rows in bulk | Yes |
| `data_table.delete_row` | Delete one row by row ID | Yes |
| `data_table.audit_health` | Health and lineage audit (section 3) | No |

Emptying or deleting a table a rule depends on makes that rule stop matching without any
error. Check rule associations (`data_table.get`) before a delete or bulk row change.

## 3. Health audit (`data_table.audit_health`)
Parameters: `lookback_days` (14), `stale_days` (180), `correlate_rules` (True), `max_tables`
(200). Each table gets the first matching status:

| Status | Condition |
|---|---|
| EMPTY_REFERENCED | 0 rows and at least one rule references it: those rules silently fail to match |
| SCHEMA_ISSUE | Has columns but no key column |
| UNKNOWN | No rule association found and the rule scan failed, so it is unknown whether rules use it |
| ORPHAN | 0 or unknown rows, no rules, not updated for more than `stale_days` |
| RECENTLY_CREATED / RECENTLY_MODIFIED | Created or updated within `lookback_days` |
| STALE | Not updated for more than `stale_days` and no rules |
| HEALTHY | None of the above |

Rule associations come from the table's own rule list and count, plus a scan of rule text for
`%name%`. The scan regex needs a closing `%` and no `.`, so it can't match the
`%table_name.column` syntax and in practice finds no YARA-L data table references. The scan reads one page of up to 200 rules with the list's default view, so on a
tenant with more rules it is incomplete, and whether that view includes rule text is not
verified. The table's own `rules` and `rule_associations_count` are the only real signal.

On gus-sdl on 2027-01-02: 4 HEALTHY, 1 SCHEMA_ISSUE (`cmmartin_test_1`, 1 row, no key
column), 1 ORPHAN (`test_suspicious_hashes_cc`, row count not reported, no rules), 0
EMPTY_REFERENCED. The rule scan succeeded.
