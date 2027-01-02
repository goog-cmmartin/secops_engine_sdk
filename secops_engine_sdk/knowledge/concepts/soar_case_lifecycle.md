---
id: concept.soar_case_lifecycle
title: SOAR case lifecycle, alert grouping and playbook runs
type: concept
applies_to:
- secops_soar
- secops_siem
related_features:
- feature.soar.case_management
- feature.soar.case_configuration
- feature.soar.playbooks
- feature.soar.soar_settings
tags:
- soar
- cases
- alert-grouping
- playbooks
- closure
status: stable
description: How SIEM alerts become SOAR cases, how grouping, stages and playbooks shape a
  case, and what closing and reopening a case actually changes.
generated:
  by: jetski/agent
  at: '2027-01-02T06:45:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-cases-overview
  resource: https://cloud.google.com/chronicle/docs/soar/investigate/working-with-cases/cases-overview
  title: Cases overview (Google SecOps documentation)
- id: google-secops-close-cases
  resource: https://cloud.google.com/chronicle/docs/soar/investigate/working-with-cases/how-to-close-cases
  title: Resolve and close cases (Google SecOps documentation)
- id: google-secops-playbooks-screen
  resource: https://cloud.google.com/chronicle/docs/soar/respond/working-with-playbooks/whats-on-the-playbooks-screen
  title: What's on the Playbooks page (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (case.*, case_config.*, playbook.*)
---

# SOAR case lifecycle, alert grouping and playbook runs

## 1. Mental model
A SIEM detection becomes a SOAR **alert**. SOAR groups alerts into **cases**, attaches a
playbook to each alert, and analysts move the case through stages until they close it.
The case owns triage state: closing a case writes its verdict back to the linked SIEM alerts,
which is why the SDK triages through `case.*` and not through the legacy SIEM alert view
(see docs/MCP_PARITY.md).

## 2. Stages of a case

### Ingestion
SIEM alerts reach SOAR through an ingestion connector. On gus-sdl on 2027-01-02 there was one:
"Google Chronicle - Chronicle Alerts Connector 1" (Default Environment, enabled, 10 s
interval), read with `soar.ingestion_connector.search`.

### Grouping
Grouping rules decide which case an alert joins: either by shared entities inside a time
window, or by the source grouping identifier in the alert. Read them with
`case_config.alert_grouping.rule.search` and `case_config.alert_grouping.settings.get`.
On gus-sdl on 2027-01-02:
- one rule grouped all alerts by entities (37 entity types), and one grouped the
  `Wiz_Defend` product by source grouping identifier;
- settings: 2-hour grouping window, at most 20 alerts per case, overflow at 50 alerts in
  2 hours, `FallbackToSourceGroupingIdentifier=true`,
  `AllowReopenCasesForSourceGroupingIdentifier=true`.

The last setting suggests a closed case can be reopened by a new alert with the same source
grouping identifier. This is inferred from the setting name and was not observed.

### Playbook attachment
Each alert gets at most one playbook attached automatically, chosen by playbook priority
(official docs). The case alert records the playbook name and a status snapshot
(`case.triage` returns it as `alert_playbook_statuses`). `PENDING_FOR_USER` means the
playbook waits for a person to complete a step in SecOps; the SDK can't complete manual
steps. On gus-sdl on 2027-01-02, case 28893's alert ran "Composite Detections" and was
`PENDING_FOR_USER`. For the run itself, use `playbook.instances`.

### Investigation and stages
Stages are tenant-defined and ordered (`case_config.stage.list`). On gus-sdl they are
Triage, Analysis, Contain, Eradicate, Recover, Review, Close. `case.set_stage` moves a case.
Tier 2 or IR marks real incidents with `case.set_incident`.

### Closure
A case is closed with a **reason**, a **root cause** and a comment (`case.close`):
- `reason` is one of MALICIOUS, NOT_MALICIOUS, MAINTENANCE, INCONCLUSIVE, UNKNOWN.
- `root_cause` must be configured for that reason in the tenant's close definitions
  (`case_config.close_definition.list`). The SDK checks the pair before closing and lists the
  valid root causes on a mismatch. gus-sdl had 27 reason and root-cause pairs on 2027-01-02.
- Closing a case closes its open alerts. Observed live on 2026-12-31 (recorded in
  `engine/workflows/case_closure.py`): the case is reassigned to the caller and its playbook is
  terminated. The verdict is also written back to linked SIEM alerts (recorded in the
  `close_cases` docstring in `engine/facade/cases.py` and in docs/MCP_PARITY.md).
- One alert can be closed with `case_alert.update` (status CLOSE, `close_reason`, root cause,
  comment), except the last open alert of a case: close the case instead.
- `case.reopen` sets the case to OPENED and its alerts to OPEN. The assignee from closure is
  kept and the playbook does not resume.

## 3. Operational constraints
- Volume: on gus-sdl on 2027-01-02, `case.list` reported 12,126 open cases (8,724 of them
  Critical or High), 5,771 closed and 5 open incidents. Always filter case listings.
- `case.search` is bounded by a time window and has no status filter, so long-lived open
  cases are invisible to it. Use `case.list` for queues.
- SLAs: gus-sdl has no SLA definitions (`soar.sla_definition.search` returned 0 on
  2027-01-02), so SLA timers can't be used there. `soc.metrics` reports whether SLA
  definitions exist (see `concept.soc_metrics`).

## 4. Cross-system dependencies
- SIEM: rule detections create the alerts; `alert.investigate` reads the detection's UDM
  events from the linked SIEM alert.
- Gemini: the triage agent writes an investigation verdict per alert (`alert.tina.latest`);
  `case.triage` folds it into its verdict.
- Integrations: playbooks and enrichment run integration actions, so a missing or
  misconfigured integration instance stalls automation (see `feature.soar.integrations`).
