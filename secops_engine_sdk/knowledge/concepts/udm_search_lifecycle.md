---
id: concept.udm_search_lifecycle
title: UDM search lifecycle and cost in the SDK
type: concept
applies_to:
- secops_siem
related_features:
- feature.siem.native_dashboards
tags:
- search
- udm
- performance
status: stable
description: How search.udm and its siblings run a UDM query (validation, streaming, server
  caps, failure handling), which search tool fits which question, and what keeps searches
  cheap.
generated:
  by: jetski/agent
  at: '2027-01-02T06:45:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-udm-search
  resource: https://cloud.google.com/chronicle/docs/investigation/udm-search
  title: Understand search (Google SecOps documentation)
- id: google-secops-stats-search
  resource: https://cloud.google.com/chronicle/docs/investigation/statistics-aggregations-in-udm-search
  title: Analyze search data with statistics (Google SecOps documentation)
- id: google-secops-raw-log-search
  resource: https://cloud.google.com/chronicle/docs/investigation/search-raw-logs
  title: Search raw logs (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (search.udm, search.udm.stats, search.udm.aggregate, search.udm.translate)
---

# UDM search lifecycle and cost in the SDK

## 1. What happens when `search.udm` runs
1. **Validate.** The query is checked with `:validateQuery`. A syntax error ends the session
   as FAILED with the server message in `error`. A failed validation request (network, auth)
   is reported as such, not as bad syntax.
2. **Run and stream.** The search view (`legacy:legacyFetchUdmSearchView`) streams events in
   batches (`batch_size`, default 2000) up to `receive_limit` (default 10,000). Duplicate
   events across batches are dropped (`duplicates_dropped`).
3. **Finish.** `lifecycle` moves through VALIDATING, STARTING, RUNNING and ends COMPLETED,
   FAILED or CANCELLED (via `cancel_token`). Retries on 429, 5xx or network errors are listed
   in `api_retries`.

Failures are returned, not raised. Check `session.succeeded` (or call
`session.raise_for_failure()`) before treating zero events as "no matching telemetry". A
common cause is single-quoted strings: UDM uses double quotes (`metadata.event_type = "USER_LOGIN"`).

## 2. Server caps
- The server materializes at most 30,000 matching events. When more match, `capped` is True,
  `total_matched` stops at the cap, and timelines and field aggregations are samples
  (`aggregates_sampled`).
- Raw log search returns at most a 10,000-result sample (per the raw log search docs); narrow
  the time window or add a log type filter.

## 3. Pick the right tool

| Need | Capability | Notes |
|---|---|---|
| Events matching a filter | `search.udm` | Default lookback 24 h |
| Statistics: counts, grouping, outcome values | `search.udm.stats` | YARA-L `match`/`outcome` statistics as a long-running operation; polls up to `max_poll_seconds` (default 120) |
| A count grid by one or two common fields | `search.udm.aggregate` | One synchronous dashboard SQL call; lookback at most 168 h, at most 2000 rows, allow-listed fields and a restricted filter grammar |
| Turn a question into a query | `search.udm.translate` | Does not run the query; whether it uses Gemini quota is unknown |
| Autocomplete field values | `search.udm.field_values` | Values can include user IDs; project before showing |
| Unparsed or raw text | `log.raw_logs.search` | See `task.ingestion_specialist.search_raw_logs` |

## 4. Keeping searches cheap
- Bound the time window. Every search call takes `lookback_hours` or explicit start and end
  times; start small and widen.
- Set `include_detections=False` and `include_prevalence=False` on `search.udm` when you only
  need events; `search_udm` does not parse either.
- `search.udm.stats` defaults to `generate_ai_overview=True`. Set it False for automation.
- Prefer `search.udm.aggregate` or `search.udm.stats` over pulling events to count them.
- Run searches one at a time. Many parallel searches share the tenant's API quota with other
  users and agents.

Live example: on gus-sdl on 2027-01-02, `search.udm('metadata.log_type = "GCP_CLOUDAUDIT"',
lookback_hours=1, limit=10, include_detections=False, include_prevalence=False)` completed in
4.4 s, matched 586 events, returned 10, and needed no retries.

## 5. Freshness
A search only sees ingested events. If a source is delayed (see
`concept.ingestion_pipeline_topology`), a recent-window search can miss events that exist
upstream. Check `feed.timestamp_integrity_audit` for the log type before concluding an event
did not happen.
