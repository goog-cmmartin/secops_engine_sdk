---
id: task.ingestion_specialist.manage_bindplane_rollout
title: Check SecOps ingestion before and after a Bindplane rollout
type: task
persona: persona.ingestion_specialist
trigger:
- on_demand
- scheduled_weekly
capabilities_used:
- gcp_monitoring.time_series
- feed.timestamp_integrity_audit
- pipeline.search
- pipeline.get
- ingestion.labels_and_namespaces.analyze
- gcp_status.incidents.query
- forwarder.list
related_concepts:
- concept.bindplane_telemetry_architecture
- concept.ingestion_pipeline_topology
related_features:
- feature.bindplane.agent_fleet
evaluation_rules:
  baseline_required_before_rollout: true
  timestamp_anomaly_mean_delay_minutes: 60
status: stable
description: Take a SecOps-side baseline before a Bindplane configuration rollout, compare
  after it, and tell the rollout owner whether to continue or pause. The rollout itself runs
  in Bindplane Server, outside the SDK.
generated:
  by: jetski/agent
  at: '2027-01-02T07:30:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-bindplane
  resource: https://cloud.google.com/chronicle/docs/ingestion/use-bindplane-agent
  title: Deploy the Bindplane agent for collection (Google SecOps documentation)
- id: google-secops-monitoring
  resource: https://cloud.google.com/chronicle/docs/ingestion/ingestion-notifications-for-health-metrics
  title: Analyze ingestion with Cloud Monitoring (Google SecOps documentation)
- id: bindplane-docs
  resource: https://docs.bindplane.com/
  title: Bindplane documentation
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (gcp_monitoring.time_series, feed.timestamp_integrity_audit, pipeline.*)
---

# Check SecOps ingestion before and after a Bindplane rollout

## 1. Intent
A Bindplane configuration change can drop, delay or relabel data. Measure what SecOps
receives before and after the change so the rollout owner can continue or pause with
evidence.

## 2. Preconditions and limits
- The SDK cannot see or control Bindplane Server: no versions, rollout stages or pause. A person
  runs and pauses the rollout in the Bindplane console. Agent health during the rollout is
  visible: `get_chronicle_agent_metrics(metric="agent/process_uptime")` (restarts show as uptime
  resets) and `metric="agent/exporter_refused_spans_count"` (data the agent could not send).
- `gcp_monitoring.time_series` needs Google Cloud credentials with Monitoring read access on the
  SecOps project.
- Bindplane data is not a feed, so `feed.search` and `feed.audit_health` do not cover it.

## 3. Procedure

### Step 1: Baseline before the rollout
Record ingestion volume per collector and log type for the previous 24 h:
```python
engine.query_cloud_monitoring(
    filter_str='metric.type = "chronicle.googleapis.com/ingestion/log/record_count" '
               'AND resource.type = "chronicle.googleapis.com/Collector"',
    hours=24, alignment_period="3600s", per_series_aligner="ALIGN_SUM",
    cross_series_reducer="REDUCE_SUM",
    group_by_fields=["resource.label.collector_id", "resource.label.log_type"],
    page_size=1000)
```
The method returns one page; if `next_page_token` is set, page through it.
Also run `feed.timestamp_integrity_audit(days=1, persist=False)` and keep the rows for the log
types the rollout touches.

### Step 2: Check pipeline configuration
If the change includes a SecOps data processing pipeline, read it with `pipeline.search` and
`pipeline.get` (processors, stream bindings, Bindplane link) before and after.

### Step 3: Compare after the rollout
Repeat Step 1 over the same length of window after the change. Look for:
- a collector or log type whose hourly volume drops sharply or to zero;
- a log type that appears under a new name (a processor changed the log type);
- a log type whose mean delay rises above 60 minutes or starts showing negative deltas.

Also check that namespace and label conventions survived the change
(`ingestion.labels_and_namespaces.analyze`; see `concept.ingestion_labels_and_namespaces`).

### Step 4: Advise the rollout owner

| Result | Advice |
|---|---|
| Volume and delay match the baseline | Continue |
| Volume drop or new delay confined to changed collectors | Pause in Bindplane and review the changed processors (filters, batching, log type) |
| Drop across unrelated collectors too | Check `gcp_status.incidents.query` for a platform incident before blaming the rollout |

## 4. Forwarder migrations
Forwarders reached end of life on January 1, 2027 and cannot ingest after April 1, 2027. When
a rollout replaces a forwarder, use `forwarder.list` to confirm which forwarders remain and
compare their collector volume before and after the cut-over. The SDK never changes
forwarders.

## 5. Live example
On gus-sdl on 2027-01-02, 24-h `ingestion/log/record_count` grouped by `collector_id`
returned 5 collectors. The largest (`aaaa1111-aaaa-1111-aaaa-1111aaaa1111`, which the SDK maps
to "Collection Agent") sent about 43.4 million records; `aaaa1111-aaaa-1111-aaaa-1111aaaa1112`
(mapped to "BindPlane Enterprise Google") sent 6,118. The names come from the SDK's collector
map in `engine/workflows/health_utils.py`, not from official documentation. Rollout behaviour
inside Bindplane Server (canary stages, automatic pause) was not verified: no Bindplane
credentials exist in the demo environment.
