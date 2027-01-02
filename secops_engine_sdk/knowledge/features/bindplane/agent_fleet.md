---
id: feature.bindplane.agent_fleet
title: Bindplane collector fleets as seen from Google SecOps
type: feature
platform: bindplane
sdk_capabilities:
- pipeline.search
- pipeline.get
- gcp_monitoring.time_series
- feed.timestamp_integrity_audit
- forwarder.list
- forwarder.get
mcp_tools:
- search_log_processing_pipelines
- get_log_processing_pipeline
- query_gcp_cloud_metrics
- audit_timestamp_integrity
- list_forwarders
- get_forwarder
related_concepts:
- concept.bindplane_telemetry_architecture
- concept.ingestion_pipeline_topology
status: stable
description: What the SDK can observe about Bindplane collectors (data processing pipelines,
  per-collector ingestion metrics, delay per log type) and what it cannot (collector
  inventory, versions, rollouts).
generated:
  by: jetski/agent
  at: '2027-01-02T07:30:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-bindplane
  resource: https://cloud.google.com/chronicle/docs/ingestion/use-bindplane-agent
  title: Deploy the Bindplane agent for collection (Google SecOps documentation)
- id: google-secops-data-processing-pipelines
  resource: https://cloud.google.com/chronicle/docs/ingestion/data-processing-pipeline
  title: Manage data processing pipelines (Google SecOps documentation)
- id: google-secops-monitoring
  resource: https://cloud.google.com/chronicle/docs/ingestion/ingestion-notifications-for-health-metrics
  title: Analyze ingestion with Cloud Monitoring (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (pipeline.*, gcp_monitoring.time_series, forwarder.*)
---

# Bindplane collector fleets as seen from Google SecOps

## 1. Scope
The SDK has no Bindplane adapter and does not call the Bindplane Server API. It observes a
Bindplane fleet only from the Google SecOps and Google Cloud side. Agent versions, configurations
and rollout state stay in the Bindplane Server console. Agent health (uptime, memory, CPU, queue,
refused spans) is visible through Cloud Monitoring agent metrics.
MCP tool names listed above are reserved names; no MCP server ships today.

## 2. Capabilities

| Capability | Use for Bindplane |
|---|---|
| `pipeline.search`, `pipeline.get` | SecOps data processing pipelines: processors, stream bindings and the Bindplane console link (`bindplane_url`) |
| `gcp_monitoring.time_series` | Chronicle ingestion metrics (`chronicle.googleapis.com/ingestion/log/record_count`, `.../bytes_count`, `normalizer/log/record_count`) on resource `chronicle.googleapis.com/Collector`, labelled by `collector_id` and `log_type`. A drop for one collector is the clearest fleet signal the SDK can see |
| `gcp_monitoring.time_series` (`get_chronicle_agent_metrics`) | Agent health per `collector_id`: `agent/process_uptime` (a reset means a restart; a missing series means the agent stopped reporting), `memory_used`, `cpu_seconds`, `exporter_queue_size` against `exporter_queue_capacity`, and refused span counts |
| `feed.timestamp_integrity_audit` | Delay and clock skew per log type, which covers collector-delivered data |
| `forwarder.list`, `forwarder.get` | Read-only inventory of deprecated forwarders still to migrate to Bindplane |

`feed.search` and `feed.audit_health` cover SecOps feeds only. Bindplane streams are not
feeds and do not appear there.

## 3. Constraints
- Reads only. The SDK never creates, changes or deletes pipelines, collectors or forwarders.
- `gcp_monitoring.time_series` needs Google Cloud credentials with Monitoring read access on the
  SecOps project; one metric type per call.
- Mapping a `collector_id` to a Bindplane agent name needs the Bindplane console. The SDK only
  maps a few well-known collector IDs to generic names.

## 4. Live state
On gus-sdl on 2027-01-02: one data processing pipeline ("crowdstrike") with a Bindplane link,
and 2 forwarders (DemoverseForwarder, Wrapper-SDK-Forwarder), both ACTIVE after the January 1,
2027 end of life. Cloud Monitoring `ingestion/log/record_count` over 24 h showed 5 collector
IDs; `aaaa1111-aaaa-1111-aaaa-1111aaaa1112`, which the SDK's collector map
(`engine/workflows/health_utils.py`, not official documentation) names "BindPlane Enterprise
Google", sent 6,118 records. No Bindplane credentials exist in the demo environment, so
collector-level facts (agent names, versions, rollouts) were not checked.
