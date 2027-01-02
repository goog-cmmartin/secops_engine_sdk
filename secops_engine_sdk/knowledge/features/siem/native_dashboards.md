---
id: feature.siem.native_dashboards
title: SIEM native dashboards and dashboard queries
type: feature
platform: secops_siem
sdk_capabilities:
- dashboard.search
- dashboard.get
- dashboard.execute_query
- dashboard.validate_query
- dashboard.health_check
- dashboard.audit_health
- search.udm.stats
- search.udm.aggregate
mcp_tools:
- search_dashboards
- get_dashboard
- execute_dashboard_query
- validate_dashboard_query
- run_dashboard_health_check
- audit_dashboard_health
- search_udm_stats
- aggregate_udm
related_concepts:
- concept.udm_search_lifecycle
- concept.detection_lifecycle
- concept.soc_metrics
status: stable
description: Native dashboards through the SDK - finding dashboards by ID or title, running
  their chart queries or inline queries, and which SDK workflows depend on specific
  dashboards.
generated:
  by: jetski/agent
  at: '2027-01-02T06:40:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-dashboards-overview
  resource: https://cloud.google.com/chronicle/docs/reports/native-dashboards
  title: Dashboards overview (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (dashboard.*, search.udm.stats, search.udm.aggregate)
---

# SIEM native dashboards and dashboard queries

## 1. Scope
Native dashboards are built from charts, each backed by a YARA-L 2.0 statistics query over
UDM events, detections, ingestion metrics and other data sources. The SDK uses the v1alpha
`nativeDashboards`, `dashboardCharts` and `dashboardQueries:execute` endpoints. Agents use
dashboard queries to get aggregated numbers without a raw event search.

On gus-sdl on 2027-01-02 there were 118 dashboards: 110 CURATED (Google-provided) and 8
CUSTOM. Detection-related titles included Rule Detections Overview, Rule Detections Summary,
Rule Observability, Data Ingestion and Health, Health Hub, Playbook Dashboard (SOAR) and
Case & Incident Analytics (SOAR).

## 2. Reads

| Capability | Use |
|---|---|
| `dashboard.search` | Filter by text and `dashboard_type` (CURATED or CUSTOM); `limit` 50 by default. Filtering is client-side over the full list |
| `dashboard.get` | One dashboard with its charts and (by default) their queries, by ID or title |
| `dashboard.execute_query` | Run a chart query by query ID, or an inline `query_text`. `time_unit`/`time_value` (default DAY, 1) or `start_time`/`end_time`, `filters`, `clear_cache`. Returns rows |
| `dashboard.validate_query` | Compile a statistics query without running it |
| `dashboard.health_check` | Run every chart query of one named dashboard and summarise ingestion health |
| `dashboard.audit_health` | Find broken chart queries, empty placeholders, recent changes and stale dashboards |
| `search.udm.stats` | Statistics search as a long-running search operation with streamed results |
| `search.udm.aggregate` | Counts of UDM events grouped by up to 2 allow-listed fields, in one dashboard SQL query (lookback up to 168 h, up to 2000 rows) |

`dashboard.get` by title: an ID-shaped value is fetched directly; anything else, or an ID
that returns 400 or 404, is matched case-insensitively against trimmed display names. On
gus-sdl on 2027-01-02, `dashboard.get("Rule Detections Overview")` resolved to
`8c706509-d2c9-4f1c-9572-5f96f10e0df6` with 19 charts.

## 3. SDK workflows that depend on dashboards
- `rule.audit_health`: Rule Detections Overview (least active rules, risk score, MITRE tactics,
  threat categories) and Rule Observability (detection latency), matched by chart title.
- `rule.detection_series`, `rule.decay.telemetry`, `rule.case_environments`: dashboard queries.
- `mitre.analyze_coverage`: an ingestion query for the log types seen in the window.
- `playbook.decay_audit`: an inline query over playbook run events (30 days).
- `playbook.audit_health`: fixed query IDs from the "Playbook Dashboard (SOAR)".
- `dashboard.health_check`: resolves a dashboard by name and runs all its chart queries.

`rule.audit_health` finds its two dashboards by ID and their charts by title.
`overview_dashboard_available` or `observability_dashboard_available` is False only when the
dashboard can't be read or none of its target charts ran; failed queries are listed in
`telemetry_errors`. A renamed chart is skipped silently, with no error and the flag still True.
Check that `least_active_rules` and the latencies are not empty before trusting SILENT_DECAY or
HIGH_LATENCY results.

## 4. Writes
`dashboard.create`, `dashboard.update`, `dashboard.delete`, `dashboard.duplicate`,
`dashboard.chart.add`, `dashboard.chart.update` and `dashboard.chart.remove` change the
tenant and need approval. Curated dashboards are Google-provided; to customise one, duplicate it (editing a curated
dashboard in place was not tested).
