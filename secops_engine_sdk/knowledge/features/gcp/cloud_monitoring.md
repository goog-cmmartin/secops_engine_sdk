---
id: feature.gcp.cloud_monitoring
title: Cloud Monitoring metrics for Chronicle ingestion and API health
type: feature
platform: gcp
sdk_capabilities:
- gcp_monitoring.time_series
mcp_tools:
- query_gcp_cloud_metrics
related_concepts:
- concept.ingestion_pipeline_topology
status: stable
description: Query Cloud Monitoring time series for Chronicle ingestion volume, normalizer
  outcomes and SecOps API response codes, using the exact metric names and filter rules
  the live API accepts.
generated:
  by: jetski/agent
  at: '2027-01-02T07:30:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-health-metrics
  resource: https://cloud.google.com/chronicle/docs/ingestion/ingestion-notifications-for-health-metrics
  title: Use Cloud Monitoring for ingestion notifications (Google SecOps documentation)
- id: cloud-monitoring-filters
  resource: https://cloud.google.com/monitoring/api/v3/filters
  title: Monitoring filters (Google Cloud documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (gcp_monitoring.time_series)
---

# Cloud Monitoring metrics for Chronicle ingestion and API health

## 1. Purpose
Read Chronicle metrics from Cloud Monitoring in the SecOps project to spot ingestion drops,
parsing failures and SecOps API errors. Uses Application Default Credentials, so the caller needs
`roles/monitoring.viewer` on the project.

## 2. SDK methods
- `gcp_monitoring.time_series`: `query_cloud_monitoring(filter_str, start_time=None,
  end_time=None, hours=24, project_id=None, alignment_period=None, per_series_aligner=None,
  cross_series_reducer=None, group_by_fields=None, page_size=50, page_token=None)`. Calls
  `GET monitoring.googleapis.com/v3/projects/<p>/timeSeries` and returns typed series with points.
  One page per call.
- `get_chronicle_ingestion_metrics(metric="ingestion/log/record_count", lookback_hours=24,
  log_types=None, group_by_log_type=True, alignment_period_s=3600)`: the preferred helper for
  Chronicle metrics. It accepts one of `ingestion/log/record_count`, `ingestion/log/bytes_count`
  or `normalizer/log/record_count`, filters on resource type
  `chronicle.googleapis.com/Collector`, aligns with `ALIGN_SUM`, groups by
  `resource.label.log_type` and follows all pages.
- `get_chronicle_normalizer_metrics(hours=24, log_type=None, group_by_log_type=False)`: parser
  outcomes from `normalizer/log/record_count`, summed per `state` (parsed, dropped,
  failed_parsing), optionally per log type.
- `get_chronicle_api_metrics(hours=24, as_counts=False, group_by_response_class=False)`:
  `serviceruntime.googleapis.com/api/request_count` for service `chronicle.googleapis.com`.
  Per-second rates by default; `as_counts=True` gives request counts per alignment period, and
  `group_by_response_class=True` splits 2xx, 4xx and 5xx.
- `get_chronicle_agent_metrics(metric="agent/process_uptime", hours=24, group_by_collector=True)`:
  one collector agent metric (Bindplane / SecOps collection agent) per `collector_id`. Allowed:
  `agent/process_uptime`, `memory_used`, `cpu_seconds`, `exporter_queue_size`,
  `exporter_queue_capacity`, and the accepted and refused span counts for exporter, processor
  and receiver. GAUGE metrics are averaged, DELTA metrics summed.

## 3. Filter rules (checked live)
- A filter must match **exactly one** metric type. `metric.type = starts_with("chronicle.googleapis.com/...")`
  returns HTTP 400 "The provided filter matches more than one metric". Use
  `metric.type = "<full metric type>"`.
- `log_type` is a **resource** label: filter on `resource.label.log_type`, not
  `metric.label.log_type`.
- `normalizer/log/record_count` has a metric label `state` with values `parsed`, `dropped` and
  `failed_parsing` (seen on gus-sdl). Group by `metric.label.state` to get parse failure rates.
- The SDK's Chronicle helpers all use exact metric types (fixed on 2027-01-02; before that the
  normalizer, agent and legacy ingestion helpers sent `starts_with` filters and got HTTP 400).
- Metric types on gus-sdl (metricDescriptors, 2027-01-02) also include `forwarder/last_heartbeat`,
  `ingestion/log/quota_rejected_bytes_count`, `ingestion/quota_limit`, per-source `is_unhealthy`
  gauges and `log_processing_pipeline/*`; query them with `query_cloud_monitoring` and one exact
  type.

## 4. On gus-sdl (2027-01-02, last 24 hours)
- `ingestion/log/record_count` returned 59 log types. The largest were BRO_JSON (about 35.8
  million records), WINEVTLOG (5.2 million) and SQUID_WEBPROXY (1.2 million).
- `normalizer/log/record_count` by state: 41.7 million parsed, 1.76 million dropped, 286
  failed_parsing.
- SecOps API requests by response class: 85,169 2xx, 1,438 4xx, 58 5xx (about 1.7% 4xx).

- Collector agents: `agent/process_uptime` reported 100 collector IDs in the last hour
  (`collection_agent/<uuid>`); `agent/exporter_refused_spans_count` was 0 for the 3 agents that
  report it. `forwarder/*` metrics had no series (no data from forwarders).
