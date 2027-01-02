---
id: concept.ingestion_pipeline_topology
title: Log ingestion paths and latency in Google SecOps
type: concept
applies_to:
- secops_siem
- bindplane
- gcp
related_features:
- feature.siem.feed_management
- feature.siem.parser_lifecycle
tags:
- ingestion
- latency
- pipelines
status: stable
description: The ways logs enter Google SecOps, the UDM timestamps that mark each stage, and
  which SDK capability measures delay at which point.
generated:
  by: jetski/agent
  at: '2027-01-02T06:45:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-feeds
  resource: https://cloud.google.com/chronicle/docs/administration/feed-management
  title: Work with the feeds UI (Google SecOps documentation)
- id: google-secops-bindplane
  resource: https://cloud.google.com/chronicle/docs/ingestion/use-bindplane-agent
  title: Deploy the Bindplane agent for collection (Google SecOps documentation)
- id: google-secops-ingestion-api
  resource: https://cloud.google.com/chronicle/docs/reference/ingestion-api
  title: Ingest data with the Ingestion API (deprecation notice)
- id: google-secops-forwarder
  resource: https://cloud.google.com/chronicle/docs/install/forwarder-linux
  title: Install and configure the forwarder (deprecation notice)
- id: google-secops-monitoring
  resource: https://cloud.google.com/chronicle/docs/ingestion/ingestion-notifications-for-health-metrics
  title: Analyze ingestion with Cloud Monitoring (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (feed.*, log.import, forwarder.*, gcp_monitoring.time_series, soc.metrics)
---

# Log ingestion paths and latency in Google SecOps

## 1. Ingestion paths

| Path | What it is | SDK view |
|---|---|---|
| Feeds | SecOps pulls from a source (S3, SQS, GCS, Azure Event Hub, vendor APIs) or receives pushes (HTTPS webhook, Pub/Sub push) | `feed.search`, `feed.get`, `feed.audit_health`; writes `feed.create`/`update`/`enable`/`disable`/`delete` need approval |
| Bindplane collectors | OpenTelemetry collectors send to the Chronicle API (or the legacy Ingestion API) | Not feeds. Visible only through Health Hub, Cloud Monitoring, `pipeline.search` and `feed.timestamp_integrity_audit` (per log type) (see `concept.bindplane_telemetry_architecture`) |
| Direct Google Cloud ingestion | Cloud Logging, Cloud Audit and other Google Cloud data sent natively | Health Hub and Cloud Monitoring per log type |
| API import | `logs:import` with raw lines for one log type | `log.import` (a confirmed write; imported data is permanent and rules evaluate it) |
| Forwarder | Deprecated. End of life January 1, 2027; no ingestion after April 1, 2027 | Read-only: `forwarder.list`, `forwarder.get` |

The legacy Ingestion API is deprecated and will be discontinued on July 20, 2027. Plan
migrations to the Chronicle API.

On gus-sdl on 2027-01-02 there were 9 feeds (3 ACTIVE, 1 SUCCEEDED, 5 INACTIVE) across 7
source types, 2 forwarders still ACTIVE, and most volume came from non-feed paths: the top
product sources over 24 h were Zeek JSON (about 16.5 GB) and Windows Event (about 8.5 GB).

## 2. Timestamps along the path
- `metadata.event_timestamp`: when the event happened at the source (set by the parser).
- `metadata.collected_timestamp`: when a collector or feed picked it up, if set.
- `metadata.ingested_timestamp`: when SecOps ingested it.

`ingested_timestamp - event_timestamp` is the end-to-end delay. A negative value means the
event claims a future time: a clock or timezone problem at the source or in the parser.

## 3. Where to measure delay

| Question | Capability | Notes |
|---|---|---|
| Is a feed failing or disabled? | `feed.audit_health` | Feed state plus Health Hub per-source status |
| What is the p95 delay for a source? | `feed.audit_health` (`latency_p95` per finding) | From the Health Hub "latency status by source" chart; only for feeds that Health Hub reports |
| Which log types are delayed or skewed? | `feed.timestamp_integrity_audit` | Mean delay and delay buckets per log type (`computation.feed_timestamp_skew`) |
| Did volume drop for a log type or collector? | `gcp_monitoring.time_series` | Chronicle metrics `ingestion/log/record_count`, `ingestion/log/bytes_count`, `normalizer/log/record_count`, labelled by `log_type` and `collector_id` |
| How much does ingestion delay slow case detection? | `soc.metrics` | `ingest_latency`: first ingestion minus earliest event time per case (median, p90) |

On gus-sdl on 2027-01-02, Health Hub reported p95 latency of 28.35 s for GCP_CLOUDAUDIT, while
the timestamp audit showed a mean delay of 287 minutes for NIX_SYSTEM. The two measure
different things: Health Hub covers the delivery path it sees, the timestamp audit covers the
whole span from event time, including replayed or backfilled data.

## 4. Reading the signals
- High delay with a healthy feed usually sits upstream: collector buffering, source batching,
  or replayed data. Check the source before tuning SecOps.
- Negative deltas point at source clocks or parser timezone handling, not the pipeline.
- Detection timeliness depends on ingestion delay: an event cannot match a rule before it is
  ingested. Measure the effect with `soc.metrics` rather than assuming a fixed threshold.
