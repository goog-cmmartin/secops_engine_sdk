---
id: feature.soar.playbooks
title: SOAR playbooks and playbook runs
type: feature
platform: secops_soar
sdk_capabilities:
- playbook.search
- playbook.get
- playbook.categories
- playbook.instances
- playbook.audit_health
- playbook.decay_audit
- playbook.attach
- playbook.save
- playbook.update_widget
- playbook.delete
mcp_tools:
- search_playbooks
- get_playbook
- list_playbook_categories
- get_alert_playbook_instances
- audit_soar_playbook_health
- audit_playbook_decay
- attach_playbook_to_alert
- save_playbook
- update_playbook_widget
- delete_playbooks
related_concepts:
- concept.soar_case_lifecycle
status: stable
description: Reading SOAR playbooks and their runs on case alerts, auditing playbook health
  and decay, and the playbook writes the SDK has (none are in any persona's agent_writes).
generated:
  by: jetski/agent
  at: '2027-01-02T06:45:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-playbooks-screen
  resource: https://cloud.google.com/chronicle/docs/soar/respond/working-with-playbooks/whats-on-the-playbooks-screen
  title: What's on the Playbooks page (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (playbook domain)
---

# SOAR playbooks and playbook runs

## 1. Purpose and scope
Playbooks automate enrichment and response on case alerts. Regular playbooks attach to
alerts by trigger and priority (one automatic attachment per alert); nested blocks are
reusable parts called from playbooks. Agents use these capabilities to see which playbook ran
on an alert, where it stopped, and whether the automation estate is healthy.

## 2. Reads

| Capability | Returns | Notes |
|---|---|---|
| `playbook.search` | Playbooks and blocks with enabled flag, priority, category, environments, type | Filters: `query`, `category`, `is_enabled`, `playbook_type`, `environment`. Default `limit=100` |
| `playbook.get` | One playbook's triggers and step graph | By UUID or numeric ID; a name works only if it has no hyphen |
| `playbook.categories` | Playbook folders | |
| `playbook.instances` | The run instances on one case alert | `case_id` plus the alert group identifier or the alert ID |

For the status of the playbook on each alert, `case.triage` returns
`alert_playbook_statuses` (the snapshot stored on the case alert). `PENDING_FOR_USER` means a
manual step waits for a person in SecOps; the SDK can't complete it. On gus-sdl on 2027-01-02,
case 28893's alert ran "Composite Detections" and was `PENDING_FOR_USER`. `incident.scope`
also lists alerts whose playbook waits on a person.

On gus-sdl on 2027-01-02, `playbook.search(limit=500)` returned 106 playbooks: 46 regular and
60 nested blocks, 102 enabled, in 9 categories. The default limit of 100 would have cut the
list short.

## 3. Audits
- `playbook.audit_health(days=7)`: configuration hygiene plus run telemetry (failure rate,
  faulted actions, runtime, stuck queue) from the native "Playbook Dashboard (SOAR)" queries,
  which the workflow addresses by fixed query IDs. The dashboard existed on gus-sdl on
  2027-01-02 (28 charts). Whether it has the same IDs on other tenants is unverified; if the
  queries fail, treat the telemetry as missing, not as zero. The audit was not run live for
  this page.
- `playbook.decay_audit`: a 100-point static resilience score per playbook plus 30-day run
  telemetry (see `task.detection_engineer.audit_soar_playbook_decay`). It audits 20 playbooks by
  default (`limit`). `persist=True` (default) writes the report to the SDK's Evidence Fabric
  store (Firestore when configured, otherwise local files), not to the tenant.

## 4. Writes
None of these is in any persona's `agent_writes`, so persona toolsets don't bind them; a
human must approve their use.
- `playbook.attach`: attaches a playbook to one alert and starts it (`run_automatic=True`
  by default). This runs its actions.
- `playbook.save`: creates or updates a playbook or block.
- `playbook.update_widget`: edits an HTML widget in a playbook's views and saves it.
- `playbook.delete`: deletes playbooks by UUID, ID or name.

Import and export are facade methods (`import_playbooks`, `export_playbooks`), not registered
capabilities, so agents don't get them as tools.
