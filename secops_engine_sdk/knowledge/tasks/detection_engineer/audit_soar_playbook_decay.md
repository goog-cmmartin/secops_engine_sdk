---
id: task.detection_engineer.audit_soar_playbook_decay
title: Audit SOAR playbook resilience and decay
type: task
persona: persona.detection_engineer
trigger:
- scheduled_weekly
- on_demand
capabilities_used:
- playbook.decay_audit
- playbook.search
- playbook.get
- playbook.audit_health
related_concepts:
- concept.soar_case_lifecycle
related_features:
- feature.soar.playbooks
- feature.siem.native_dashboards
evaluation_rules:
  min_resilience_score: 70
  max_failure_rate_pct: 20.0
status: stable
description: Score SOAR playbooks and blocks for static resilience (15 rules, 100 points)
  and 30-day run failures with playbook.decay_audit, and route the findings to the
  playbook owner.
generated:
  by: jetski/agent
  at: '2027-01-02T06:40:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-playbooks-screen
  resource: https://cloud.google.com/chronicle/docs/soar/respond/working-with-playbooks/whats-on-the-playbooks-screen
  title: What's on the Playbooks screen (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (playbook.decay_audit, playbook.audit_health)
---

# Audit SOAR playbook resilience and decay

## 1. Intent
Find playbooks that fail silently, lack retries, shadow other playbooks, have gone stale, or
fail often in practice, and give the owner a concrete fix list.

## 2. Preconditions
- The detection engineer toolset (the persona owns playbook health).
- `playbook.decay_audit` reads the tenant only, but by default it also:
  - saves each report to the SDK evidence store (`persist=True`): Firestore collection
    `soar_playbooks` when Firestore is available, otherwise local files. Pass `persist=False`
    for a read-only run;
  - asks Gemini (`gemini-2.5-flash`) for a four-part narrative (`generate_brief=True`), with a
    deterministic text fallback; `narrative_source` says which was used.

## 3. Procedure

### Step 1: Run the audit
`playbook.decay_audit(category=None, workflow_identifier=None, limit=20, lookback_days=30)`.
It reads the playbook catalogue, filters by playbook ID or name (`workflow_identifier`) or by
category substring, takes the first `limit` playbooks, fetches each definition, scores it and
adds run telemetry from one dashboard query over playbook run events. Raise `limit` to cover
the whole catalogue.

On gus-sdl on 2027-01-02 (`limit=3, persist=False, generate_brief=False`): 106 playbooks in
the catalogue; of the 3 audited, the average score was 63.7 and 2 were degraded. Telemetry was
available. Playbook "Mitre" (category Demoverse-Blocks) scored 77 (grade C) with ERR-01 (9
steps without retries) and ERR-04 findings.

### Step 2: Read the scores
Each playbook starts at 100 and loses points per rule:

| Rule | Check | Points |
|---|---|---|
| HYG-01 | Enabled playbook in debug mode | -15 |
| ERR-01 | Action steps without retries | -2 per step, at most -10 |
| ERR-02 | Enrichment step that stops the playbook on failure | -5 |
| ERR-03 | Containment step (isolate, block, quarantine) set to auto-skip on failure | -3 |
| ERR-04 | Action step with no retry, no auto-skip and no FAULTED path | -8 |
| HITL-01 | Human step without a timeout | -5 |
| HITL-OBS | Human step present (information) | 0 |
| PRIO-01 | Priority 3 with broad or empty trigger (shadowed) | -5 |
| PRIO-02 | Priority 1, environment `*`, broad trigger (intercepts everything) | -5 |
| PRIO-03 | Priority 1 with nested blocks (orchestrator pattern, information) | 0 |
| MAINT-01 | Enabled, created over a year ago, unmodified for 90, 180 or 365 days | -3, -6 or -10 |
| MAINT-02 | Never modified after creation (created over 90 days ago) | -3 |
| EXEC-01 | Enabled with 0 runs in the window (only when telemetry is available and `lookback_days` is at least 30) | -5 |
| EXEC-02 | At least 5 runs and failure rate above 20% | -10 |
| EXEC-03 | More than 1000 runs in 30 days | -3 |

Grades: A at 90 or more, B 80, C 70, D 60, F below 60. `degraded_playbooks_count` counts
playbooks with a score below 70 or a failure rate above 20%. If `telemetry_available` is false,
the EXEC rules were not evaluated; say so in the report.

### Step 3: Cross-check runtime health (optional)
`playbook.audit_health` is a separate audit built on the Playbook Dashboard analytics (failure
spikes, faulted actions, queue latency). Use it to confirm EXEC findings. It was not run in
this refresh.

### Step 4: Evaluate
- **Pass:** score at least 70 and failure rate at most 20%.
- **Fail:** score below 70 (grade D or F) or failure rate above 20%.

These thresholds match the SDK's `degraded` definition.

## 4. Remediation and escalation
Fixes are made by the playbook owner, normally in the SecOps playbook designer. The SDK can
write a full playbook definition (`playbook.save`), but that is
an approval-required write and replaces the definition, so do not use it for these fixes
without the owner. Send each failing playbook's findings with their `remediation` text and
`affected_steps`:
- HYG-01: turn off debug mode.
- ERR-03: turn off auto-skip on containment steps and add a FAULTED branch that escalates.
- ERR-02 and ERR-04: add retries, auto-skip for enrichment, or a FAULTED path.
- EXEC-02: check the failing integration's credentials and faulted action logs.
- EXEC-01: confirm whether the trigger is obsolete before disabling; disabling is a change the
  owner approves.
