---
id: computation.feed_timestamp_skew
type: Attested Computation
title: Feed ingestion timestamp skew and latency audit
description: The statistics query that feed.timestamp_integrity_audit runs to measure the
  delay between event time and ingestion time per log type, and to count events stamped in
  the future (clock skew).
tags:
  - secops
  - yaral
  - ingestion
  - timestamp
  - attested
runtime: yaral_2
parameters:
  - name: days
    type: integer
    required: false
executor:
  resource: knowledge/tasks/ingestion_specialist/audit_feed_health.md
  receipt: [query_text, executed_time_range, result_rows]
attester:
  resource: knowledge/attesters/yaral_equality.py
status: stable
generated:
  by: jetski/agent
  at: '2027-01-02T06:45:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
  - id: sdk-capabilities
    resource: docs/CAPABILITIES.md
    title: SDK capability catalogue (feed.timestamp_integrity_audit, dashboard.execute_query)
  - id: sdk-workflow
    resource: secops_engine_sdk/engine/workflows/timestamp_integrity.py
    title: TIMESTAMP_INTEGRITY_QUERY, the query this computation must match
  - id: google-secops-stats-search
    resource: https://cloud.google.com/chronicle/docs/investigation/statistics-aggregations-in-udm-search
    title: Analyze search data with statistics (Google SecOps documentation)
---

# Computation

```sql
$log_type = strings.to_upper(metadata.log_type)

match:
    $log_type

outcome:
    $total = count(metadata.id)
    $average_difference_minutes = math.round(cast.as_int(avg(metadata.ingested_timestamp.seconds - metadata.event_timestamp.seconds)) / 60, 2)
    $cnt_lt_0_hours = sum(
        if(metadata.ingested_timestamp.seconds - metadata.event_timestamp.seconds < 0, 1, 0)
    )
    $cnt_0_1_hours = sum(
        if(metadata.ingested_timestamp.seconds - metadata.event_timestamp.seconds >= 0 AND metadata.ingested_timestamp.seconds - metadata.event_timestamp.seconds <= 3600, 1, 0)
    )
    $cnt_1_2_hours = sum(
        if(metadata.ingested_timestamp.seconds - metadata.event_timestamp.seconds > 3600 AND metadata.ingested_timestamp.seconds - metadata.event_timestamp.seconds <= 7200, 1, 0)
    )
    $cnt_gt_2_hours = sum(
        if(metadata.ingested_timestamp.seconds - metadata.event_timestamp.seconds > 7200, 1, 0)
    )

order:
    $average_difference_minutes desc
```

# Description and logic

This is a copy of `TIMESTAMP_INTEGRITY_QUERY` in `engine/workflows/timestamp_integrity.py`. If the
two differ, the workflow is the source of truth and this file must be updated.

- The delta is `metadata.ingested_timestamp - metadata.event_timestamp` (not
  `collected_timestamp`).
- `feed.timestamp_integrity_audit(days=7)` runs it as a YARA-L statistics query through
  `dashboard.execute_query` (`dialect="YL2"`, `time_unit="DAY"`, `time_value=str(days)`).
- Per log type it returns the event count, the mean delay in minutes, and counts in four
  buckets: negative (event time in the future), 0-1 h, 1-2 h, over 2 h.
- The workflow flags a log type as an anomaly when the mean delay is over 60 minutes or any
  event has a negative delta. Each log type is labelled NEW or HEALTHY. With a stored
  baseline, anomalies seen before become PREVIOUSLY_KNOWN, and earlier anomalies that are now
  clean or absent become RESOLVED.
- Replayed or backfilled data inflates the mean: a high mean with most events in the
  over-2-h bucket can mean old events were imported, not that the pipeline is slow. Check the
  source before calling it a pipeline stall.

Live example: on gus-sdl on 2027-01-02, a 1-day run returned 48 log types. NIX_SYSTEM had a
mean delay of 287 minutes with 758,831 of 794,778 events over 2 h; INFOBLOX_DHCP was the only
log type with negative deltas.

# Attestation contract

`knowledge/attesters/yaral_equality.py` (`attest_yaral`) checks a receipt against this file:
1. Provenance: `receipt.query_text` equals the query above after comments and whitespace are
   normalized.
2. Fidelity: a claimed value matches `receipt.result_rows`.

The SDK does not build this receipt. `TimestampIntegrityReport` carries the per-row results
(`log_types[*].raw`) but not the query text, so a caller that wants attestation must assemble
the receipt itself: the query text from `TIMESTAMP_INTEGRITY_QUERY`, the time range it passed,
and the rows.
