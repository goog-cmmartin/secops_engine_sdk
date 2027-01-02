---
id: task.platform_engineer.check_udm_search_performance
title: Check UDM search performance and errors with a canary probe
type: task
persona: persona.platform_engineer
trigger:
- scheduled_weekly
- on_demand
capabilities_used:
- search.udm
- search.udm.aggregate
- dashboard.execute_query
- gcp_status.incidents.query
- feed.timestamp_integrity_audit
- log.product_sources.stats
related_concepts:
- concept.udm_search_lifecycle
related_features:
- feature.siem.native_dashboards
evaluation_rules:
  probe_lookback_hours: 1
  failed_probes_before_escalation: 3
status: stable
description: Measure whether UDM search works and how long it takes by running a small fixed
  search, since the SDK has no tenant-wide search latency or failure-rate telemetry.
generated:
  by: jetski/agent
  at: '2027-01-02T06:45:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-udm-search
  resource: https://cloud.google.com/chronicle/docs/investigation/udm-search
  title: Understand search (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (search.udm, search.udm.aggregate, gcp_status.incidents.query)
---

# Check UDM search performance and errors with a canary probe

## 1. Intent
Tell whether UDM search is working and responsive for this tenant, and separate a platform
problem from a slow or malformed query.

## 2. What the SDK can and cannot measure
- No SDK capability reports tenant-wide UDM search latency percentiles or failure rates. Health
  Hub and Data Health Deep Dive cover ingestion and parsing, not search. Do not report p50 or
  p95 search latency from them.
- The SDK can time its own searches. A fixed, small probe run on a schedule gives a comparable
  series.
- Cloud Audit Logs for the Chronicle API (`gcp_logging.search`) may record search calls if
  Data Access audit logging is enabled; this was not verified.

## 3. Procedure

### Step 1: Run the probe
Pick a log type that always has data (check `feed.timestamp_integrity_audit(days=1,
persist=False)` or `log.product_sources.stats`). Then run:
```python
session = engine.search_udm('metadata.log_type = "GCP_CLOUDAUDIT"', lookback_hours=1,
                            limit=10, include_detections=False, include_prevalence=False)
```
Record `session.lifecycle`, `session.succeeded`, `(session.completed_at - session.started_at)`,
`session.total_matched`, `len(session.api_retries)` and `session.error`.

### Step 2: Run a synchronous comparison
Time `search.udm.aggregate(filter='metadata.log_type = "GCP_CLOUDAUDIT"', group_by=[],
lookback_hours=1)`, or the same filter as an inline `dashboard.execute_query` (for example
`outcome: $n = count(metadata.id)`). Both use the dashboard query path, so they show whether a
slowdown is specific to the search view.

### Step 3: Interpret

| Observation | Meaning |
|---|---|
| Probe COMPLETED, duration in line with earlier runs | Search is healthy |
| FAILED with a syntax error | The probe query is wrong; fix it (UDM strings use double quotes) |
| FAILED or slow, with 429 entries in `api_retries` | Tenant API quota pressure, often parallel automation |
| FAILED or slow, with 5xx entries, or both probes slow | Possible platform issue; go to Step 4 |
| COMPLETED but `total_matched` is 0 for a busy log type | Freshness, not search: check ingestion delay for the log type |

The probe duration depends on query, window and load; no official latency target exists for
it. Compare against the tenant's own earlier runs rather than a fixed number.

### Step 4: Rule out a platform incident
Call `gcp_status.incidents.query(only_active=True)` for Google SecOps disruptions.

## 4. Escalation
- After `failed_probes_before_escalation` consecutive failed probes without a known cause,
  escalate to the SecOps platform owner with the probe records and any active incident.
- For quota pressure, find the automation issuing parallel searches and serialize it; raising
  API quota is a support request, not an SDK action.

## 5. Live example
On gus-sdl on 2027-01-02, the Step 1 probe completed in 4.4 s, matched 586 events, returned 10
and had no retries.
