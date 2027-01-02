---
id: task.platform_engineer.monitor_chronicle_gcp_telemetry
title: Monitor Chronicle ingestion and API health in Cloud Monitoring and Cloud Logging
type: task
persona: persona.platform_engineer
trigger:
- scheduled_daily
- on_demand
capabilities_used:
- gcp_monitoring.time_series
- gcp_logging.search
related_concepts:
- concept.ingestion_pipeline_topology
related_features:
- feature.gcp.cloud_monitoring
- feature.gcp.cloud_logging
evaluation_rules:
  warning_ingestion_drop_pct: 20.0
  critical_api_error_pct: 5.0
status: stable
description: Check Chronicle ingestion volume per log type, parser outcomes and SecOps API
  error rates in Cloud Monitoring, then look for matching errors in Cloud Logging.
generated:
  by: jetski/agent
  at: '2027-01-02T06:28:35Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-health-metrics
  resource: https://cloud.google.com/chronicle/docs/ingestion/ingestion-notifications-for-health-metrics
  title: Use Cloud Monitoring for ingestion notifications (Google SecOps documentation)
- id: cloud-logging-query-language
  resource: https://cloud.google.com/logging/docs/view/logging-query-language
  title: Logging query language (Google Cloud documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (gcp_monitoring.time_series, gcp_logging.search)
---

# Monitor Chronicle ingestion and API health in Cloud Monitoring and Cloud Logging

## 1. Intent
Catch ingestion drops, parser failures and SecOps API errors from Google Cloud telemetry, and
find the log entries that explain them.

## 2. Preconditions
- The SecOps Google Cloud project ID (the engine's project by default).
- Application Default Credentials with `roles/monitoring.viewer` and `roles/logging.viewer` on
  that project.
- Metric names and filter rules: `feature.gcp.cloud_monitoring` and `feature.gcp.cloud_logging`.

## 3. Procedure

### Step 1: Ingestion volume per log type
Call `get_chronicle_ingestion_metrics(metric="ingestion/log/record_count", lookback_hours=24)`
(it runs `gcp_monitoring.time_series` with `ALIGN_SUM` per log type). Run it again for the same
window one week earlier: the helper has no start or end time, so call `query_cloud_monitoring`
with `metric.type = "chronicle.googleapis.com/ingestion/log/record_count" AND resource.type = "chronicle.googleapis.com/Collector"`,
explicit `start_time` and `end_time`, `alignment_period="3600s"`,
`per_series_aligner="ALIGN_SUM"`, `cross_series_reducer="REDUCE_SUM"`,
`group_by_fields=["resource.label.log_type"]` and `page_size=1000` (it returns one page; gus-sdl has 59 log types), or compare against a stored result. A log type down more than 20% is a warning; a log type that
drops to zero needs a feed check (`feed.audit_health`).

### Step 2: Parser outcomes
Call `query_cloud_monitoring` with
`metric.type = "chronicle.googleapis.com/normalizer/log/record_count" AND resource.type = "chronicle.googleapis.com/Collector"`,
`alignment_period="3600s"`, `per_series_aligner="ALIGN_SUM"`, `cross_series_reducer="REDUCE_SUM"`,
`group_by_fields=["metric.label.state", "resource.label.log_type"]` and `page_size=1000` (one
page only; log types times states can exceed the default 50). Rising `failed_parsing` or
`dropped` counts for a log type point to a parser problem. Do not use
`get_chronicle_normalizer_metrics`: its `starts_with` filter fails with HTTP 400.

### Step 3: SecOps API errors
Call `query_cloud_monitoring` with
`metric.type = "serviceruntime.googleapis.com/api/request_count" AND resource.type = "consumed_api" AND resource.label.service = "chronicle.googleapis.com"`
`alignment_period="3600s"`, `per_series_aligner="ALIGN_SUM"`, `cross_series_reducer="REDUCE_SUM"`
and `group_by_fields=["metric.label.response_code_class"]`. Error rate = 5xx divided by all
requests; above 5% is critical. To separate quota errors (429) from other 4xx, group by
`metric.label.response_code` instead (documented label, not checked on gus-sdl).

### Step 4: Matching log entries
Call `gcp_logging.search` over the same window, one page at a time:
- `query_secops_errors(hours=24)` for `severity >= ERROR`;
- `resource.type : "chronicle" AND timestamp >= "<RFC 3339 start>"` for Chronicle ingestion
  activity logs;
- `query_secops_audit_logs(hours=24, human_only=True)` for configuration changes made by people.
Do not use `starts_with(...)` in Logging filters; the API rejects right-hand side functions.

## 4. Escalation and limits
- Ingestion drop with matching feed errors: hand to the ingestion specialist (feed health tasks).
- Parser failures: hand to the detection or parser owner with the log type and counts.
- Sustained 5xx or 429 on the SecOps API: tell the platform administrator; 429s may need a quota
  increase.
- The SDK cannot check forwarder or BindPlane agent metrics in Cloud Monitoring (no working
  single-metric query, metric names unverified). Use the BindPlane tasks for collector health.
- On gus-sdl on 2027-01-02 (last 24 hours): 59 log types ingesting, led by BRO_JSON (about 35.8
  million records); normalizer states 41.7 million parsed, 1.76 million dropped, 286
  failed_parsing; API responses 85,169 2xx, 1,438 4xx, 58 5xx (5xx under 0.1%); sampled
  `severity >= ERROR` entries were all SOAR container logs (`soar-logs`). Cloud Logging also
  returned 429 under shared load before the adapter's retry succeeded.
