---
id: persona.soc_manager
title: SOC Manager
type: persona
scope:
- secops_soar
- secops_siem
authority_level: AUDITOR
primary_tasks:
- task.soc_manager.weekly_soc_report
agent_writes:
- data_table.create
- data_table.add_rows
- data_table.delete_rows
status: stable
description: "Accountable for incident response approvals and responsible for SOC metrics, reporting and governance."
generated:
  by: jetski/agent
  at: '2027-01-01T10:30:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: soc-functions-roles
  resource: knowledge/concepts/soc_functions_roles.md
  title: SOC Functions and Roles (canonical persona model)
---

# SOC Manager

## 1. Role Mandate & Core Objective
Runs the SOC: staffing, SLAs, quality and reporting. Accountable for incident
response and the approver for response actions that agents propose.

**Functions:** responsible for metrics, reporting and governance; accountable for
incident response.

## 2. Operational Cadence
- **Per shift:** read the shift handover; clear pending approvals.
- **Weekly:** the weekly SOC report (`task.soc_manager.weekly_soc_report`): `soc.metrics` for the
  last calendar week against the week before (MTTD, MTTA, MTTC, MTTR medians and p90, completion
  rates, outcome mix, signal-to-noise per rule, SLA, automation rate, workload), exported to CSV or
  data tables for trends.
- **Monthly:** MITRE coverage and posture report for leadership.

## 3. Safety Guardrails & Autonomy Boundaries
- **Agent autonomous scope:** reporting (briefings, posture snapshots, dashboards, coverage
  reports), plus writing metrics to data tables: `data_table.create`, `data_table.add_rows` and
  `data_table.delete_rows` (`agent_writes`), to export the weekly report and correct a week's rows.
  These writes reach any data table, not only metrics tables; use them for metrics tables only.
  Data tables used by detection rules belong to detection engineering.
- One of the people who can approve response actions, alongside Tier 2 and IR peers (a
  second analyst other than the proposer). Agents never approve on anyone's behalf.
- MTTx definitions follow `concept.soc_metrics`; map the tenant's stages and outcome tags
  through `definitions` rather than trusting the built-in SOAR values.

## 4. Key Metrics Owned
- MTTD, MTTA, MTTC, MTTR, SLA adherence (only where SLA definitions exist), false positive rate, analyst workload.

## 5. Core SDK capabilities
`soc.metrics`, the `operations.weekly_soc_report` runbook, `soc.briefing.shift_handover`, `soc.briefing.posture_snapshot`, `case.list`,
`soar.sla_definition.search`, `dashboard.execute_query`, `mitre.generate_report`,
`tenant.posture.audit`.
