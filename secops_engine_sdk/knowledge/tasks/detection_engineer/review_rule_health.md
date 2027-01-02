---
id: task.detection_engineer.review_rule_health
title: Review detection rule health and curated deployment posture
type: task
persona: persona.detection_engineer
trigger:
- scheduled_daily
- scheduled_weekly
- on_demand
capabilities_used:
- rule.audit_health
- rule.deployment.list
- rule.errors
- rule.get
- rule.verify
- rule.decay.audit
- rule.patch
- rule.deployment.update
- rule.retrohunt.run
- rule.retrohunt.get
- curated_detections.deployments.list
- curated_detections.audit_health
related_concepts:
- concept.detection_lifecycle
related_features:
- feature.siem.rules_engine
- feature.siem.curated_detections
evaluation_rules:
  max_paused_rules: 0
  max_limited_rules: 0
  min_curated_enabled_pct: 60.0
status: stable
description: Find custom rules that are paused, throttled, erroring or slow with
  rule.audit_health, fix them with approval and test with a retrohunt, and check the
  curated rule set deployment posture.
generated:
  by: jetski/agent
  at: '2027-01-02T06:40:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-yara-l-best-practices
  resource: https://cloud.google.com/chronicle/docs/detection/yara-l-best-practices
  title: Apply YARA-L 2.0 rule best practices (Google SecOps documentation)
- id: google-secops-curated-detections
  resource: https://cloud.google.com/chronicle/docs/detection/curated-detections
  title: Manage curated detections (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (rule.audit_health, rule.retrohunt.*, curated_detections.*)
---

# Review detection rule health and curated deployment posture

## 1. Intent
Find rules that are not producing detections when they should (PAUSED, LIMITED, erroring,
slow), get them fixed, and confirm curated rule sets are deployed as intended.

## 2. Preconditions
- The agent runs with the detection engineer toolset. Reads are autonomous. `rule.patch`,
  `rule.deployment.update` and `rule.retrohunt.run` need approval (see
  `persona.detection_engineer`).
- `rule.audit_health` reads every rule, deployment and execution error plus two dashboards. On
  gus-sdl on 2027-01-02 it took about 40 s for 310 rules and 17,611 error records.

## 3. Procedure

### Step 1: Run the audit
Call `rule.audit_health()`. Keep `error_lookback_days=None` (the default) so the report counts
old errors too; the rule status already ignores errors older than 7 days unless the deployment
is PAUSED or LIMITED. Before reading results, check `telemetry_errors` and the
`*_available` flags: a failed dashboard read means latency and silence were not checked.

### Step 2: Triage execution issues
Read `execution_issue_counts` and the findings with `status == EXECUTION_ERROR`, in this order:

| `execution_issue` | Meaning | Priority |
|---|---|---|
| PAUSED | Deployment paused by the platform for constantly using too many resources. No detections until the rule is edited | Critical: silent detection gap |
| LIMITED | Throttled for high resource use; may be paused if it stays limited | High |
| TIMEOUT | Recent query timeouts | Medium |
| ERROR | Other errors in the last 7 days | Medium: read them with `rule.errors(rule_id_or_name=...)` |

On gus-sdl on 2027-01-02 the only execution issue was PAUSED rule
`vt_relationships_file_downloaded_from_url`: 1,171 errors in the last 7 days, 10,290 on record,
last message "This rule is paused because it constantly consumed too many resources, please
update the rule". `rules_with_only_old_errors` counts custom rules with errors on record but no
`execution_issue`: enabled rules with no errors in the last 7 days, plus disabled or
unknown-state rules whatever the age of their errors. It was 75; on gus-sdl those 75 were
observed as DEFAULT with no error in the last 7 days (see `concept.detection_lifecycle`).

### Step 3: Review the other statuses
- HIGH_LATENCY (13 on gus-sdl on 2027-01-02): ingestion-to-detection above 30 minutes. Narrow
  the events and shorten the match window, or accept an hourly or daily run frequency.
- MISCONFIGURED_ALERTING (5): enabled with alerting off. Confirm with the rule owner whether
  this is intended (a signal-only rule) before turning alerting on.
- SILENT_DECAY: at most 10 rules can be flagged (it uses the "Least 10 active rules" chart).
  For a full silence review run `rule.decay.audit` (90 days), which also flags compilation
  breakage and UDM fields with no recent values.
- DISABLED and UNKNOWN: list them for the owner; UNKNOWN means no deployment record.

### Step 4: Fix and test (approval required)
For PAUSED, LIMITED and TIMEOUT, follow the remediation steps on the finding (from the YARA-L
best practices): filter on `metadata.log_type` and `metadata.event_type` first, shorten the
match window, drop leading-wildcard regexes, exclude empty join values, move large inline lists
to a data table.
1. `rule.get` for the current text; draft the edit; `rule.verify` it.
2. With approval: turn alerting off (`rule.deployment.update`), `rule.patch`, then
   `rule.retrohunt.run(rule, hours=..., confirm=True)` over a window where the rule used to fire.
   Compare detections with `rule.retrohunt.get`.
3. Restore alerting. The SDK's remediation text says the platform resumes a paused rule after
   an update (not verified live); confirm the deployment's `executionState` is DEFAULT on the
   next `rule.deployment.list`.

### Step 5: Check curated deployments
Call `curated_detections.deployments.list`. On gus-sdl on 2027-01-02, 185 of 232 rule sets
(80%) had PRECISE enabled (180 alerting), 184 had BROAD enabled and no BROAD deployment was
alerting. Run `curated_detections.audit_health` when you need findings (BROAD alerting, BROAD
without PRECISE, high firing volume) and the newest and oldest curated rules; it is slower
because it reads each rule set's deployments separately. The SDK does not report retired
curated rules.

### Step 6: Evaluate

| Result | Condition |
|---|---|
| Healthy | No PAUSED or LIMITED rules, all telemetry available, curated PRECISE enabled on at least 60% of rule sets |
| Warning | Any LIMITED, TIMEOUT or ERROR issue, HIGH_LATENCY rules, or unexplained MISCONFIGURED_ALERTING |
| Critical | Any PAUSED rule, or telemetry unavailable for the run |

The 60% curated threshold is a local policy value, not a Google benchmark.

## 4. Escalation and limits
- Editing, disabling or deleting a production rule, changing alerting or running a retrohunt
  needs approval. A retrohunt on a rule with alerting on can raise alerts and SOAR cases.
- `rule.audit_health` does not recompile rules and cannot see why a curated rule set is noisy;
  use `feature.siem.curated_detections` tuning capabilities for that.
