---
id: concept.soc_metrics
title: SOC MTTx metrics and how to measure them from SOAR case data
type: concept
applies_to:
- secops_soar
- secops_siem
related_features:
- feature.soar.case_management
- feature.soar.case_configuration
- feature.siem.native_dashboards
tags:
- metrics
- mttx
- kpi
- soc-manager
- governance
status: stable
description: Why the built-in SOAR MTTx values mislead, the recommended definitions (MTTD, MTTA, MTTC, MTTR) built on configurable stages and outcome tags, the case and case_history dashboard data sources, and their limits, as verified on a live tenant.
generated:
  by: jetski/agent
  at: '2027-01-01T21:00:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: mttx-blog
  resource: https://medium.com/@thatsiemguy
  title: "From PRD to App: Building SecOps MTTx Reports with Gemini and the SecOps SDK (Chris Martin, Sep 2025)"
- id: soar-data-dashboard
  resource: https://cloud.google.com/chronicle/docs/reference/soar-data-dashboard
  title: SOAR data in native dashboards (case and case_history)
---

# SOC MTTx metrics

## 1. Use `soc.metrics`, not the built-in values
The native SOAR dashboards ("SOC Workflow Monitoring") define:
- **MTTA** = case created → first `ASSIGNEE_CHANGE`;
- **MTTR** (labelled "MTTC") = case created → last `CLOSE_CASE`, as a mean.

Both mislead:
- Assignment is not acknowledgement. Playbooks and role queues assign instantly, and most cases are never assigned to a person: 392 of 4,478 on gus-sdl over 30 days.
- Created → closed counts queue time twice. It also mixes true positives, false positives and automated closures (24% on gus-sdl).
- A mean hides skew. The built-ins offer no MTTD, no MTTC and no outcome split.

`soc.metrics` reports the built-in pair only as `google_reference`, for comparison.

## 2. Recommended definitions (the defaults)

| KPI | Definition | Why |
|---|---|---|
| MTTD | Case created − **earliest event time** among the case's alerts (`case.alerts.metadata.collection_elements.references.event.metadata.event_timestamp`) | Uses event time, not ingestion time, so pipeline delay doesn't hide dwell time |
| Ingestion latency | First ingestion − earliest event | A separate pipeline-health KPI, not part of MTTD |
| MTTA | First action (first `STAGE_CHANGE` after creation) − created | Measures when someone or something started working the case |
| MTTC | First entry into a containment stage − first action | Needs a containment stage |
| MTTR | First resolution (entering a closed stage, or the case closed, whichever is first) − first action | Measures resolution from the start of work, excluding the queue time already counted in MTTA |

Median and p90 are the headline figures. On gus-sdl (30 days) MTTD had a median of 54 min but a mean of 10,345 min, because replayed data carries old event times.

**Completion rate** per KPI is the share of cases that have the events the KPI needs. It measures process adherence: a low MTTR completion rate means cases are not being resolved the way the definition expects.

**Cohort:** cases **created** in the window. Cases still open have no MTTR, so short windows show low MTTR completion.

## 3. Stages and outcome tags vary: configure, don't assume
The default SOAR stages (Triage, Assessment, Investigation, Incident, Improvement, Research) are poor for MTTx, and customers change them. The recommended set is modelled on NIST SP 800-61 and SANS PICERL: New, Triage, Analysis, Containment, Eradication & Recovery, Post-Incident Review, Closed. Outcome is recorded with case tags: **True Positive**, **True Positive – Benign**, **False Positive**.

- MTTx on all cases is noise; true-positive-only figures and **signal-to-noise per rule** need an outcome.
- Outcome tags are case-level: an alert-level closure is not recorded in `case_history`.

Every definition is a parameter (`definitions`):

| Key | Default |
|---|---|
| `first_action_activities` | `["STAGE_CHANGE"]` |
| `contained_stages` | `["Containment", "Contain"]` |
| `resolved_stages`, `resolved_on_close` | `["Closed", "Close"]`, true |
| `outcome_tags` | True Positive → TRUE_POSITIVE, True Positive - Benign → BENIGN, False Positive → FALSE_POSITIVE |
| `outcome_from_closure` | none. Maps closure reasons when a tenant records outcome at closure |

Configured stages and tags are checked against the tenant's `caseStageDefinitions` and `caseTagDefinitions` first. Anything missing is a **warning that lists what the tenant has**. Example, gus-sdl: stages Triage, Analysis, **Contain**, Eradicate, Recover, Review, **Close**; no True/False Positive tags, but `Triage Agent:TRUE_POSITIVE` and `Triage Agent:FALSE_POSITIVE` from the Gemini triage agent. Map them with:

```python
engine.get_soc_metrics(days=30, definitions={"outcome_tags": {
    "Triage Agent:TRUE_POSITIVE": "TRUE_POSITIVE", "Triage Agent:FALSE_POSITIVE": "FALSE_POSITIVE"}})
```

## 4. Data sources and their limits (verified 2027-01-01)
- `case_history` fields: name, case_response_platform_info, event_time, stage, assignee, priority, status, incident, important, sla_type, case_activity, agent_investigation_state, alert_count. Activities seen: STAGE_CHANGE, CREATE_CASE, CLOSE_CASE, PRIORITY_CHANGE, ASSIGNEE_CHANGE, MARK_IMPORTANT, MARK_INCIDENT, REOPEN_CASE, EXCEEDED_SLA.
- `case` fields: name, display_name, stage, priority, status, response_platform_info, environment, assignee, important, incident, create_time, update_time, closure_details (reason, root_cause, case_closed_action), tags, tasks, wall_activities, alerts (with UDM events), overflow_case, type, source, description, score, creator_user, last_modifying_user, custom_fields.
- The case record has **no close time**. The native "closure time" charts use `update_time`; `case_history` gives the exact time.
- `case` cannot be joined with `case_history` in one query ("joining case with other datasources is not supported"), and `case_history` has no environment. `soc.metrics` runs one per-case query on each and joins them in the SDK, so every KPI can be filtered by environment.
- There is no `percentile` function. Rows default to a `limit` of 1,000; up to 10,000 is allowed. `soc.metrics` sets 10,000, splits windows into 7-day chunks, merges per-case aggregates, and warns if a chunk still reaches the cap.
- SLA breaches are `EXCEEDED_SLA` activities. Zero breaches with zero SLA definitions means nothing is measured, and `soc.metrics` says so.
- Role-queue assignees (`@Tier1`) have no email, so dashboard workload charts lose them. `soc.metrics` counts workload from `case.list`.
