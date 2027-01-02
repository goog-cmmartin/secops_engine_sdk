---
id: task.ingestion_specialist.audit_feed_health
title: Audit feed health and ingestion delay
type: task
persona: persona.ingestion_specialist
trigger:
- scheduled_daily
- on_demand
capabilities_used:
- feed.audit_health
- feed.search
- feed.get
- feed.timestamp_integrity_audit
- gcp_monitoring.time_series
- gcp_status.incidents.query
related_concepts:
- concept.ingestion_pipeline_topology
related_features:
- feature.siem.feed_management
evaluation_rules:
  max_unexplained_failed_feeds: 0
  timestamp_anomaly_mean_delay_minutes: 60
status: stable
description: Find feeds that are failing, silent or delayed, separate real problems from
  disabled feeds and replayed data, and hand failures to the feed owner with evidence.
generated:
  by: jetski/agent
  at: '2027-01-02T06:45:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-feeds
  resource: https://cloud.google.com/chronicle/docs/administration/feed-management
  title: Work with the feeds UI (Google SecOps documentation)
- id: google-secops-monitoring
  resource: https://cloud.google.com/chronicle/docs/ingestion/ingestion-notifications-for-health-metrics
  title: Analyze ingestion with Cloud Monitoring (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (feed.audit_health, feed.timestamp_integrity_audit, gcp_monitoring.time_series)
---

# Audit feed health and ingestion delay

## 1. Intent
Confirm that every feed expected to collect is collecting, spot delayed or clock-skewed log
types, and route each real failure to whoever owns the source.

## 2. Preconditions
- Read access to the SecOps instance. All steps are reads.
- `gcp_monitoring.time_series` also needs Google Cloud credentials with Monitoring read access
  on the SecOps project.

## 3. Procedure

### Step 1: Run the feed audit
Call `feed.audit_health()`. It lists every feed and classifies each finding:

| Status | Meaning |
|---|---|
| FAILED | Feed state FAILED, or Health Hub shows the source Critical. `anomaly_description` carries the failure message and `remediation_steps` starts with the server's `errorAction` when present, followed by generic SDK checks |
| IRREGULAR | Health Hub shows the source Warning (intermittent gaps) |
| HIGH_LATENCY | Health Hub p95 latency is in hours or days |
| INACTIVE | Feed is disabled on purpose; not a failure |
| UNKNOWN | State is not ACTIVE, RUNNING, SUCCEEDED, FAILED or INACTIVE (for example STATE_UNSPECIFIED) |
| HEALTHY | Collecting; the description says whether Health Hub confirmed it or it is state-only |

The enum also defines SILENT_PUSH_STOP, but the current workflow never assigns it: a push feed
that stopped sending shows up only through Health Hub (FAILED or IRREGULAR) or a volume drop
(Step 4).

Check `health_hub_available`, `deep_dive_available` and `telemetry_errors` first. If Health Hub
was unavailable, every classification is state-only. `lookback_days` is accepted but not used
by the current workflow; Health Hub charts use their own window.

### Step 2: Inspect each non-healthy feed
Call `feed.get(feed_id)` for the configuration and failure details. For INACTIVE feeds, confirm
with the owner whether the source is retired (then the feed should be deleted, with approval)
or was disabled by mistake.

### Step 3: Check delay per log type
Call `feed.timestamp_integrity_audit(days=1, persist=False)` (`persist=False` keeps the run
read-only). A log type is an anomaly when its mean delay exceeds 60 minutes or it has events
with negative delay. Before escalating a high mean, look at the buckets: if most events are
over 2 h while the feed is healthy, the data may be replayed or backfilled.

### Step 4: Confirm volume for suspect sources (optional)
For a log type that looks silent, call `gcp_monitoring.time_series` with
`metric.type = "chronicle.googleapis.com/ingestion/log/record_count"` and a `log_type`
resource label filter. A drop to zero confirms a stall; steady volume points to a reporting
issue.

### Step 5: Rule out a platform incident
If several unrelated feeds fail at once, call `gcp_status.incidents.query(only_active=True)`
before opening tickets per feed.

## 4. Decide and escalate

| Finding | Action |
|---|---|
| FAILED with an auth or credential message | Ask the source owner to rotate or fix credentials; do not change the feed yourself |
| FAILED or IRREGULAR without a clear cause | Escalate with `anomaly_description`, `health_hub_status` and the feed ID |
| HIGH_LATENCY or timestamp anomaly on a healthy feed | Check upstream (source batching, collectors) before changing SecOps |
| Negative delay | Report to the source owner: clock or timezone problem, or a parser timezone bug |
| INACTIVE | Report only; disabled is a choice, not a fault |

Feed changes (`feed.update`, `feed.enable`, `feed.disable`, `feed.delete`,
`feed.generate_secret`) are writes that need human approval.

## 5. Live example
On gus-sdl on 2027-01-02, `feed.audit_health` audited 9 feeds: 4 HEALTHY, 5 INACTIVE (two
Crowdstrike, SentinelOne, Microsoft Defender for Endpoint, Crowdstrike Alerts), none FAILED;
Health Hub reported GCP_CLOUDAUDIT p95 latency at 28.35 s. The 1-day timestamp audit flagged
NIX_SYSTEM (mean 287 minutes) and INFOBLOX_DHCP (negative deltas).
