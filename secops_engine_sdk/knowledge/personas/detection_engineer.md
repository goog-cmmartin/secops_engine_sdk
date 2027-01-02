---
id: persona.detection_engineer
title: SecOps Detection Engineer
type: persona
scope:
- secops_siem
- secops_soar
authority_level: L2_OPERATIONS
primary_tasks:
- task.detection_engineer.review_rule_health
- task.detection_engineer.audit_mitre_coverage
- task.detection_engineer.audit_soar_playbook_decay
- task.detection_engineer.retrohunt_curated_rules
agent_writes:
- rule.curated_copy.create
- rule.curated_copy.retrohunt
- case.create_manual
agent_pinned_params:
  rule.curated_copy.retrohunt:
    attach_to_case: null
status: stable
description: SecOps Detection Engineer (persona reference in Google SecOps).
generated:
  by: jetski/agent
  at: '2027-01-02T07:00:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-docs
  resource: https://cloud.google.com/chronicle/docs
  title: Google SecOps Official Documentation
---

# SecOps Detection Engineer

## 1. Role Mandate & Core Objective
The Detection Engineer builds, tests, deploys, and tunes YARA-L detection rules. They maintain alignment with the MITRE ATT&CK matrix and monitor Google curated detection updates to eliminate detection blind spots. They also own SOAR automation: playbook health and resilience.

**Functions (see `concept.soc_functions_roles`):** responsible for detection and for detection engineering & automation; contributes to telemetry & data management, threat hunting and threat intelligence.

## 2. Operational Cadence
- **Daily:** Review `rule.audit_health` execution issues (PAUSED first: a silent detection gap; then LIMITED, TIMEOUT, ERROR) and alert volume spikes.
- **Weekly:** Audit rule health (execution state, zero-match rules) and curated rule set deployments and noisy rules. The SDK has no feed of curated content changes.
- **Weekly:** Audit SOAR playbook resilience and execution failures.

## 3. Safety Guardrails & Autonomy Boundaries
- **Autonomous Scope:** Validate rules, list revisions, audit execution health, run UDM searches over historical data. Retrohunts (`rule.retrohunt.list/get`) are reads; `rule.retrohunt.run` needs approval, because on a rule with alerting on its detections can raise alerts and SOAR cases (turn alerting off first to test quietly).
- **Curated rule copies (`agent_writes`):** `rule.curated_copy.create` and `rule.curated_copy.retrohunt` create or reuse custom-rule copies of curated rules, always disabled and not alerting, and retrohunt them. The copies never run live or alert, so these writes cannot change production detection. The toolset pins `attach_to_case` off: attaching detections to an existing case needs approval.
- **Manual cases (`agent_writes`):** `case.create_manual` opens a case for findings that did not come from an alerting rule (a copy retrohunt, a hunt, an out-of-band report), optionally with the detections attached to that new case. It is assigned to the caller by default.
- **Approval Required:** Disabling production detection rules, modifying curated rule exclusion sets, editing alerting thresholds.
