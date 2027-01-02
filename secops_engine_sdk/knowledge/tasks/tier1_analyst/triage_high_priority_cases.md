---
id: task.tier1_analyst.triage_high_priority_cases
title: Triage open Critical and High cases
type: task
persona: persona.tier1_analyst
trigger:
- continuous
- incident_triggered
capabilities_used:
- identity.caller
- case.list
- case.triage
- alert.tina.latest
- case.related_by_entity
- case.assign
- case.comment
- case.close
- case.reopen
related_concepts:
- concept.soar_case_lifecycle
- concept.entity_identity_resolution
related_features:
- feature.soar.case_management
- feature.soar.case_configuration
- feature.soar.playbooks
evaluation_rules:
  close_requires_reason_root_cause_comment: true
  bulk_close_confirm_above: 10
status: stable
description: Work the queue of open Critical and High cases - triage each with the SDK's
  verdict and the Gemini investigation, close benign ones with a validated reason and root
  cause, and escalate the rest to Tier 2 with evidence.
generated:
  by: jetski/agent
  at: '2027-01-01T22:30:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-close-cases
  resource: https://cloud.google.com/chronicle/docs/soar/investigate/working-with-cases/how-to-close-cases
  title: Resolve and close cases (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (case.list, case.triage, case.close, case.reopen, identity.caller)
---

# Triage open Critical and High cases

## 1. Intent
Decide quickly whether each open Critical or High case is real, benign or needs escalation.
Close benign cases properly and hand real ones to Tier 2 with the evidence attached.

## 2. Preconditions
- The agent runs with the Tier 1 toolset (`build_persona_toolset(engine, "tier1_analyst")`):
  all reads plus the triage writes listed in `persona.tier1_analyst`.
- For "my cases", resolve the caller once with `identity.caller`. It maps the signed-in email to
  the SOAR user GUID that assignment uses.

## 3. Procedure

### Step 1: Build the queue
Call `case.list` with `status="OPENED"` and `priorities=["CRITICAL", "HIGH"]`. Add
`assignees=[<role queue or caller GUID>]` to narrow it. Use `case.list`, not `case.search`: only
`case.list` filters exactly by open or closed status and sees long-lived open cases.

### Step 2: Triage each case
Call `case.triage(case_id)`. It returns:
- `triage_verdict`, one of: CRITICAL_ESCALATION, CONTAINMENT_REQUIRED, HIGH_PRIORITY_INVESTIGATION,
  REPEAT_ACTIVE_CAMPAIGN, NOVEL_DETECTION, STANDARD_TRIAGE, LIKELY_FALSE_POSITIVE,
  REPEAT_RESOLVED_DUPLICATE, INFORMATIONAL, CLOSED_NO_ACTION;
- a summary and recommended actions;
- title and entity precedents;
- each alert's latest **Gemini investigation verdict**, when one exists (many alerts have none;
  the assessment says so). This is the strongest signal; a high-confidence FALSE_POSITIVE moves
  the verdict toward closure;
- each alert's playbook and its status (`alert_playbook_statuses`).

Notes:
- `fetch_summary=True` (the default) generates the Gemini case summary, which is a write allowed
  for Tier 1.
- `apply_stage_update` and `post_comment` are off unless you set them.
- For a single alert, `alert.tina.latest` reads its Gemini verdict directly.

### Step 3: Check for a wider pattern
If precedents show repeat entities, call `case.related_by_entity` for open related cases.
Entities of type GENERIC, THREATSIGNATURE, OUTCOME and UNKNOWN are skipped, as are noisy values;
THREATACTOR, THREATCAMPAIGN and MALWARE are skipped unless `include_threat_actors=True`.

### Step 4: Decide and act

| Decision | Action |
|---|---|
| Benign (for example LIKELY_FALSE_POSITIVE with agreeing Gemini verdicts, or a duplicate) | `case.close(case_id, reason, root_cause, comment)`. The SDK checks `reason` and `root_cause` against the tenant's close definitions first and lists valid options on a mismatch. More than 10 cases in one `case.close` call need `confirm=True`. State is read back, and closing a case closes its open alerts. For a duplicate, use reason NOT_MALICIOUS with a duplicate root cause (there is no "Duplicate" reason). Avoid root cause "Other": it can't drive tuning (see `concept.soc_metrics`) |
| Real or unclear | `case.comment` with the evidence, then `case.assign` to the Tier 2 queue (or a person by email or GUID). Incident declaration is a Tier 2 or IR decision: Tier 1 has no `case.set_incident` and should leave `case.ai_investigate`'s `escalate_incident` and `escalate_alert_priority` off, since they write the incident flag and alert priority |
| Closed in error | `case.reopen(case_ids, comment)` |

### Step 5: Watch playbooks waiting on a person
`case.triage` reports each alert's playbook status. `PENDING_FOR_USER` means the playbook is
blocked until someone completes a step in SecOps; the SDK can't complete manual steps. On gus-sdl
on 2027-01-01, Critical case 28893's "Composite Detections" playbook was in this state. Flag these in
the comment or escalation.

## 4. Escalation and limits
- Any response action (remediation, containment, manual actions) needs approval from a second
  analyst (Tier 2, IR or SOC Manager), obtained through the harness.
- SLA timers: on gus-sdl there are no SLA definitions and the case record carries no SLA
  fields, so SLA-based prioritisation can't be verified there. Check `soc.metrics` (its `sla`
  block reports whether SLA definitions exist) before relying on SLAs.
