---
id: feature.siem.parser_lifecycle
title: Log parsers and parser extensions
type: feature
platform: secops_siem
sdk_capabilities:
- parser.log_types.list
- parser.search
- parser.get
- parser.run
- parser.diagnose_unparsed
- parser.audit_health
- parser.extensions.search
- parser.extensions.get
- parser.log_type_setting.get
- parser.create
- parser.copy
- parser.activate
- parser.deactivate
- parser.delete
- parser.extensions.create
- parser.extensions.activate
- parser.extensions.delete
mcp_tools:
- list_log_types
- search_parsers
- get_parser
- run_parser
- diagnose_unparsed_logs
- audit_parser_health
- search_parser_extensions
- get_parser_extension
- get_log_type_setting
- create_parser
- copy_parser
- activate_parser
- deactivate_parser
- delete_parser
- create_parser_extension
- activate_parser_extension
- delete_parser_extension
related_concepts:
- concept.ingestion_pipeline_topology
status: stable
description: SDK coverage of Google SecOps parsers (CBN) and parser extensions - discovery,
  testing, unparsed-log diagnosis, health audit, and the guarded create and activate
  lifecycle.
generated:
  by: jetski/agent
  at: '2027-01-02T06:45:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-parsers
  resource: https://cloud.google.com/chronicle/docs/event-processing/parsing-overview
  title: Parsers overview (Google SecOps documentation)
- id: google-secops-prebuilt-parsers
  resource: https://cloud.google.com/chronicle/docs/event-processing/manage-parser-updates
  title: Manage prebuilt parsers (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (parser.*, parser.extensions.*)
---

# Log parsers and parser extensions

## 1. Scope
A parser (CBN, Logstash-style code) turns raw logs of one log type into UDM events. Google
ships prebuilt parsers; a custom parser replaces the prebuilt one while active. A parser
extension adds or overrides field mappings on top of the active parser without replacing it.
MCP tool names listed above are reserved names; no MCP server ships today.

## 2. Reads and tests

| Capability | What it does |
|---|---|
| `parser.log_types.list(query, limit=100)` | Finds log type IDs and display names |
| `parser.search(log_type="-", creator="ALL", state="ALL", query, limit=50)` | Lists parsers; `creator` filters on the creator source (for example `CUSTOMER`) |
| `parser.get(log_type, parser_id=None)` | Parser metadata and decoded CBN code |
| `parser.run(log_type, raw_log_text, parser_cbn=None)` | Runs parser code against a raw log and returns the parsed events; a read-only test |
| `parser.diagnose_unparsed(log_type, lookback_hours=168, limit=5)` | Raw log search for `raw = /.*/ log_source IN ["<display name>"] parsed = false`, then runs each match through the active parser to show why it fails |
| `parser.audit_health(lookback_days=7)` | Classifies parsers as HEALTHY, FAILED, IRREGULAR, VERSION_DRIFT, EXTENSION_CONFLICT, INACTIVE_NO_PARSER or UNKNOWN from parser state plus Health Hub parser charts |
| `parser.extensions.search`, `parser.extensions.get` | Extensions per log type, with decoded snippet and test log |
| `parser.log_type_setting.get(log_type)` | Parsing settings for a log type |

## 3. Writes
All change how live data is parsed and need human approval. None is in `agent_writes` for
`persona.ingestion_specialist`.

| Capability | Guard and behaviour |
|---|---|
| `parser.create` | Creates an INACTIVE custom parser; optional `sample_logs` (up to 50) are tested first and any failure aborts; waits for server validation (PASS or FAIL) |
| `parser.activate` | Refuses a FAIL verdict unless forced; the server deactivates the previous custom parser |
| `parser.copy` | Copies a prebuilt parser to a custom one that is ACTIVE at once; needs `confirm_activation=True` |
| `parser.deactivate` | Falls back to the prebuilt parser; needs `force` when no prebuilt parser exists (logs would go unparsed) or when the parser being deactivated is prebuilt |
| `parser.delete` | Custom parsers only; an ACTIVE parser needs `force=True` |
| `parser.extensions.create` | Dry-runs the CBN snippet against the active parser, then waits for VALIDATED or REJECTED; JavaScript snippets are refused |
| `parser.extensions.activate` | Makes an extension LIVE; the previous LIVE one becomes ARCHIVED; REJECTED needs force |
| `parser.extensions.delete` | Deletes an extension, LIVE included (extensions have no deactivate) |

Safe order for a fix: `parser.run` with the new code on real samples, `parser.create` (or
`parser.extensions.create`), review the verdict, then activate with approval.

## 4. Observed on gus-sdl
On 2027-01-02 `parser.search(creator="CUSTOMER")` returned 2 active custom parsers
(HMS_SECOPS, SQUID_WEBPROXY). A 1-hour raw log search for unparsed logs returned Zeek JSON
matches (`has_more=True`), so the tenant has unparsed data to diagnose.
