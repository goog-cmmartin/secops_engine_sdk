---
id: feature.soar.case_management
title: SOAR case management and triage
type: feature
platform: secops_soar
sdk_capabilities:
- identity.caller
- case.list
- case.search
- case.investigate
- case.timeline
- case.get_wall
- case.list_comments
- case.triage
- case.orchestrate_triage
- alert.investigate
- alert.tina.latest
- investigation.tina.list
- investigation.tina.get
- investigation.trigger
- case.get_or_create_summary
- case.get_summary
- case.ai_investigate
- case_alert.create_recommendation
- case_alert.fetch_recommendation
- case_alert.get_recommendation
- case.related_by_entity
- entity.identities.resolve
- incident.scope
- case.detection.correlate
- case.evidence.attach
- case.evidence.detach
- case.comment
- case.assign
- case.set_stage
- case.set_incident
- case.update
- case_alert.update
- case_alert.set_priority
- case.close
- case.reopen
- case.remediation_plan.list
- case.remediation_plan.get
- case.remediation_plan.actions.list
- case.remediation_plan.executions.list
- alert.remediation_plan.generate
- case.remediation_plan.execute
- case.remediation_plan.actions.add
mcp_tools:
- get_caller_identity
- list_cases
- search_cases
- investigate_case
- get_case_timeline
- get_case_wall
- list_case_comments
- triage_case
- orchestrate_case_triage
- investigate_alert
- get_alert_latest_tina_investigation
- list_tina_investigations
- get_tina_investigation
- trigger_investigation
- get_or_create_case_summary
- get_case_summary
- ai_investigate_case
- create_case_alert_recommendation
- fetch_case_alert_recommendation
- get_case_alert_recommendation
- find_related_cases_by_entity
- resolve_case_identities
- scope_incident
- correlate_silent_detections
- attach_case_evidence
- detach_case_evidence
- add_case_comment
- assign_case
- set_case_stage
- set_case_incident
- update_case
- update_case_alert
- set_case_alert_priority
- execute_bulk_close_case
- reopen_cases
- list_remediation_plans
- get_remediation_plan
- list_remediation_plan_actions
- list_remediation_action_executions
- generate_remediation_plan
- execute_remediation_plan
- add_remediation_plan_actions
related_concepts:
- concept.soar_case_lifecycle
- concept.entity_identity_resolution
- concept.soc_metrics
status: stable
description: The SDK's SOAR case capabilities - listing and searching cases, triage with
  Gemini verdicts, identity resolution and incident scoping, case writes, validated closure
  and reopen, and remediation plans - with the persona write limits that apply.
generated:
  by: jetski/agent
  at: '2027-01-02T07:30:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-cases-overview
  resource: https://cloud.google.com/chronicle/docs/soar/investigate/working-with-cases/cases-overview
  title: Cases overview (Google SecOps documentation)
- id: google-secops-close-cases
  resource: https://cloud.google.com/chronicle/docs/soar/investigate/working-with-cases/how-to-close-cases
  title: Resolve and close cases (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (case, case_alert, investigation, entity, incident)
- id: sdk-mcp-parity
  resource: docs/MCP_PARITY.md
  title: MCP parity exclusions (legacy SIEM alert tools, manual actions, remediation)
---

# SOAR case management and triage

## 1. Purpose and scope
Everything an agent does with a SOAR case: find it, understand it, decide, write the result
and close or escalate it. The Tier 1 procedure is in
`task.tier1_analyst.triage_high_priority_cases`; this page describes the capabilities it and
other personas use. MCP tool names above are reserved names; no MCP server ships today
(docs/CAPABILITIES.md).

## 2. Finding cases

| Need | Use | Notes |
|---|---|---|
| A queue (open or closed, by priority, stage, environment, assignee, incident flag) | `case.list` | Exact server-side status filter, no time window. Priorities accept `HIGH` or `PRIORITY_HIGH`. With neither `max_results` nor `page_size`, up to 1000 cases are fetched; `total_count` is the server total for the filter |
| Keyword, entity, alert name or tag lookups | `case.search` | `query` is a prefixed DSL (`Entity:<value>`, `AlertName:<name>`, `CaseIds:<id>`); a bare term returns nothing. Time-window bounded and no status filter |
| "My cases" or "assign to me" | `identity.caller` | Maps the signed-in email to the SOAR user GUID that assignment uses |

On gus-sdl on 2027-01-02, `case.list(status="OPENED", priorities=["CRITICAL","HIGH"])`
reported 8,724 of 12,126 open cases. The caller resolved to a SOAR user with SOC role 1 and
access to all environments.

## 3. Understanding a case
- `case.investigate`: case metadata, alerts, involved entities and comments.
  `case.timeline` orders creation, alerts, playbook milestones, comments and updates;
  `case.get_wall` pages the activity wall.
- `alert.investigate`: one case alert with its entities and, by default, the detection's
  enriched UDM events from the linked SIEM alert.
- Gemini triage agent verdicts: `alert.tina.latest` (one alert), `investigation.tina.list` and
  `investigation.tina.get`. Many alerts have no investigation. `investigation.trigger` starts
  one; it is a write and is in the Tier 2 `agent_writes`, not Tier 1.
- Gemini summaries and recommendations: `case.get_summary` (polls) or
  `case.get_or_create_summary`; `case_alert.get_recommendation` (polls) or its
  create and fetch halves. Generating a summary or recommendation creates it in the tenant.

## 4. Triage
- `case.triage(case_id)` combines the investigation, the Gemini summary, each alert's latest
  Gemini verdict (`tina_verdicts`), title and entity precedents, novelty, and each alert's
  playbook status (`alert_playbook_statuses`) into a `triage_verdict` with recommended
  actions. `fetch_summary=True` is the default and generates the summary;
  `apply_stage_update` and `post_comment` are off by default.
- `case.orchestrate_triage` triages several cases in parallel. Without `case_ids` it selects
  cases with `case.search` and filters closed ones client-side, so it inherits the search
  time window. For a queue, pass `case_ids` from `case.list`.
- `case.ai_investigate` runs UDM hunts on the case's indicators (14-day default). Its
  `escalate_incident`, `escalate_alert_priority` and `post_comment` options write and are off
  by default. It still generates the Gemini summary unless `dry_run=True`, which skips every
  write.

## 5. Scoping beyond the case
- `case.related_by_entity`: open and historical cases sharing entities (90-day default).
  `post_wall_comment` is off by default.
- `entity.identities.resolve`: groups the case's entities into real identities using the
  Entity Context Graph (see `concept.entity_identity_resolution`). Read-only. On gus-sdl on
  2027-01-02, case 28893 resolved into 13 identity groups with 9 graph lookups, no skipped
  entities and no lookup errors, in 43 s (the code comment estimates 10-35 s).
- `incident.scope`: the blast radius built from those identities over at most 168 hours:
  hosts and users each identity touched, counterparts not yet in the case (`new_users`,
  `new_hosts`), related open cases and alerts whose playbook waits on a person. Read-only;
  the code estimates 30-90 s per case. Not run live for this page.
- `case.detection.correlate`: searches UDM for non-alerting detections and events on the
  case's entities. `attach_to_case` and `post_wall_comment` default to off; with
  `attach_to_case=True` it writes evidence.

## 6. Writing to a case

| Capability | Effect and guardrails |
|---|---|
| `case.comment` | Adds a wall comment |
| `case.assign` | Assigns to a SOC role (`@Tier2`) or a user (email or GUID) |
| `case.set_stage`, `case.update` | Change stage, priority, assignee or incident flag |
| `case.set_incident` | Marks a case as an incident (Tier 2 and IR; Tier 1 does not have it) |
| `case.evidence.attach` / `.detach` | Add or remove detections, events or alerts as evidence |
| `case_alert.update`, `case_alert.set_priority` | Change an alert's priority, or close one alert with reason, root cause and comment. The last open alert can't be closed this way |
| `case.close` | Reason (MALICIOUS, NOT_MALICIOUS, MAINTENANCE, INCONCLUSIVE, UNKNOWN), a root cause configured for it, and a comment. The SDK validates the pair against `case_config.close_definition.list` and lists valid root causes on a mismatch. More than 10 cases need `confirm=True`. Closing closes open alerts, reassigns the case to the caller, terminates its playbook and writes the verdict to linked SIEM alerts. Bulk close does not set custom closure fields |
| `case.reopen` | Needs a comment; more than 10 cases need `confirm=True`. Alerts return to OPEN; the assignee set at close is kept and playbooks don't resume |

On gus-sdl there is no "Duplicate" close reason: use NOT_MALICIOUS with root cause "Similar
case is already under investigation". Avoid root cause "Other"; it can't drive tuning (see
`concept.soc_metrics`).

### Remediation plans
The Remediation Agent proposes response actions per alert. Reads:
`case.remediation_plan.list`, `.get`, `.actions.list`, `.executions.list`. Writes:
`alert.remediation_plan.generate` (IR `agent_writes`), `case.remediation_plan.execute` (runs
only the listed actions) and `case.remediation_plan.actions.add` (adds and runs in one call;
added actions can't be deleted). No persona lists execute or add, so they need human approval
through the harness. The SDK does not expose arbitrary manual actions
(`execute_manual_action`, deferred in docs/MCP_PARITY.md).

## 7. Who may write
`build_persona_toolset(engine, "<persona>")` binds all read capabilities plus the persona's
`agent_writes`. On 2027-01-02:
- Tier 1: triage workflows, summaries and recommendations, related cases, silent detection
  correlation, AI investigation, comment, assign, evidence attach, close, reopen. No
  `case.set_incident`; `case.ai_investigate`'s `escalate_incident` and
  `escalate_alert_priority` options (they write the incident flag and alert priority) are pinned
  off in the Tier 1 toolset (`agent_pinned_params`). Incident declaration is a Tier 2 or IR
  decision.
- Tier 2: Tier 1's writes plus `case.set_incident`, `investigation.trigger`, `alert.enrich`,
  `case_alert.set_priority`; `case.ai_investigate`'s escalation options are not pinned.
- Incident responder: `case.set_incident`, `case.set_stage`, assign, comment, evidence
  attach, `alert.remediation_plan.generate`, close, reopen.

The persona documents are the source of truth; check `agent_writes` there before relying on
this list.
