---
id: task.ingestion_specialist.search_raw_logs
title: Search raw logs and diagnose unparsed telemetry
type: task
persona: persona.ingestion_specialist
trigger:
- on_demand
- unparsed_log_spike
capabilities_used:
- log.product_sources.stats
- log.query.validate_query
- log.raw_logs.search
- parser.log_types.list
- parser.diagnose_unparsed
- parser.run
- event.investigate
related_concepts:
- concept.ingestion_pipeline_topology
- concept.udm_search_lifecycle
related_features:
- feature.siem.parser_lifecycle
- feature.siem.feed_management
evaluation_rules:
  syntax_validation_required: true
status: stable
description: Find raw or unparsed logs for a source, validate the raw log query first, and
  work out why the parser drops them.
generated:
  by: jetski/agent
  at: '2027-01-02T06:45:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-raw-log-search
  resource: https://cloud.google.com/chronicle/docs/investigation/search-raw-logs
  title: Search raw logs (Google SecOps documentation)
- id: google-secops-parsers
  resource: https://cloud.google.com/chronicle/docs/event-processing/parsing-overview
  title: Parsers overview (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (log.raw_logs.search, log.query.validate_query, parser.diagnose_unparsed)
---

# Search raw logs and diagnose unparsed telemetry

## 1. Intent
Look at the original log text when UDM does not have what you need, or when a source is
arriving but not parsing, and find the cause.

## 2. Preconditions
- Read access to the SecOps instance. All steps are reads; `parser.run` is a test that
  changes nothing.

## 3. Procedure

### Step 1: Pick the source
Call `log.product_sources.stats(lookback_hours=24)` for the product sources and bytes ingested
in the window. The raw query's `log_source` filter takes a log type display name (what
`parser.diagnose_unparsed` passes), while `log.raw_logs.search(log_types=[...])` takes
uppercase log type IDs such as `NIX_SYSTEM`. Use `parser.log_types.list(query=...)` to map
between them.

### Step 2: Validate the query
Call `log.query.validate_query(query)`. A raw log query needs a `raw` predicate:
- `raw = "text"` or `raw = /regex/`, optionally with `parsed = false` (unparsed only) or
  `parsed = true`, and `log_source IN ["<display name>"]`.
- `parsed = false` on its own is not a raw log query: the validator treats it as UDM and
  rejects it, and the search API returns 400.

A valid raw query comes back as `query_type = "QUERY_TYPE_RAW_LOG_QUERY"`. On `is_valid=False`,
fix the query using `error_message` and `error_position` before searching.

### Step 3: Search
Call `log.raw_logs.search(query, lookback_hours=1, log_types=[...], page_size=...)`. Notes:
- A bare term is wrapped as `raw = "term"`; `query_rewritten` says when this happened.
- Start with a short window. The docs describe results as a sample of at most 10,000, and the
  server applies the log type filter after its page limit, so rare log types can return fewer
  matches than exist (`has_more=True`).
- Each match carries its log type, ingestion time and, when the log parsed, the event name.

### Step 4: Diagnose unparsed logs
Call `parser.diagnose_unparsed(log_type, lookback_hours=168, limit=5)`. It searches
`raw = /.*/ log_source IN ["<display name>"] parsed = false` and runs each match through the
active parser, returning per log an `error_message`, `error_category` and the parser ID and
version. It raises if the log type has no active parser. To test a fix, run candidate code with
`parser.run(log_type, raw_log_text, parser_cbn=...)`.

### Step 5: Inspect a parsed event
When a log parses but fields look wrong, call
`event.investigate(event_id, eager_load_raw_log=True)` for the UDM fields next to the raw
payload (without the flag no raw payload is fetched).

## 4. Remediation

| Cause | Action |
|---|---|
| Payload is truncated, corrupt or in an unexpected format | Report to the source owner or fix the collector (Bindplane processor, feed settings) |
| Parser lacks a mapping for valid logs | Draft a parser extension; `parser.extensions.create` and activation need approval |
| Prebuilt parser broken for this format | Draft a custom parser via `parser.create` (INACTIVE) and get approval before activating |
| Log type wrong at ingestion | Fix the feed or collector log type setting (approval needed) |

## 5. Live example
On gus-sdl on 2027-01-02: `validate_query("parsed = false")` returned `QUERY_TYPE_UDM_QUERY`,
invalid ("field parsed does not exist"), and the search API rejected it with 400.
`raw = /.*/ parsed = false` validated as a raw log query; a 1-hour search returned 5 unparsed
Zeek JSON logs with `has_more=True`.
