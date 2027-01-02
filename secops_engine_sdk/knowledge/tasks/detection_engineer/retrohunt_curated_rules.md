---
id: task.detection_engineer.retrohunt_curated_rules
title: Retrohunt curated rules through disabled custom copies
type: task
persona: persona.detection_engineer
trigger:
- on_demand
- threat_profile_change
capabilities_used:
- content_hub.rule.get
- rule.curated_copy.prepare
- rule.curated_copy.create
- rule.curated_copy.retrohunt
- rule.retrohunt.get
- rule.detections.list
- case.evidence.attach
- case.create_manual
- ti.collection.coverage
related_concepts:
- concept.detection_lifecycle
- concept.emerging_threats
related_features:
- feature.siem.curated_detections
- feature.siem.rules_engine
evaluation_rules:
  custom_outcome_variable_limit: 20
  copies_disabled_and_not_alerting: true
  refuse_hidden_logic: true
status: stable
description: Search history with a curated rule, which the API cannot retrohunt, by copying its
  Content Hub logic into a disabled, non-alerting custom rule (outcome section pruned to the
  20-variable limit), retrohunting the copy, and attaching any detections to a case.
generated:
  by: jetski/agent
  at: '2027-01-02T10:45:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: sdk-curated-copy
  resource: engine/workflows/curated_rule_copy.py
  title: Curated rule copy workflow (verified facts in the module docstring)
- id: sdk-outcome-prune
  resource: engine/workflows/yaral_outcome_prune.py
  title: YARA-L outcome pruner
- id: google-secops-retrohunt
  resource: https://cloud.google.com/chronicle/docs/detection/manage-all-rules
  title: Manage rules and run retrohunts (Google SecOps documentation)
---

# Retrohunt curated rules through disabled custom copies

## 1. Intent
Live rules only see new data, and curated rules cannot be retrohunted through the API (no route
on v1, v1beta or v1alpha). When an emerging threat or an enabled rule set raises "did this happen
before?", run the curated logic over history through a custom copy.

## 2. Preconditions
- The curated rule ID (`ur_...`), for example from the daily emerging-threats review's covering
  rules or `ti.collection.coverage`.
- Rule write access. Copies are custom rules; they are kept disabled and not alerting.

## 3. Procedure

### Step 1: Preview
`rule.curated_copy.prepare(rule_id)` makes no writes. It shows the copy name
(`curated_copy_<rule name>`), whether the logic is visible, how many outcome variables were dropped
to fit the custom-rule limit of 20, whether the copy compiles, and whether a copy exists already
(and whether Content Hub changed since). Hidden logic and unprunable outcome sections are refused.

### Step 2: Understand the prune
- Always kept: variables the condition uses, `$suppression_key` when the rule sets
  `suppression_window`, `$risk_score`, any `keep_outcomes` you name, and everything they depend on.
- Then, while slots remain: victim and adversary identity, principal and target user, host and IP;
  `$result`, `$result_time`, `$event_count`; process command lines and paths; the rest in order.
- Dropped variables are listed in a comment at the top of the outcome section. Pass
  `keep_outcomes` if the investigation needs a dropped field.

### Step 3: Retrohunt
`rule.curated_copy.retrohunt(rule_id, hours=... or start_time/end_time, attach_to_case=...,
confirm=True)` creates or reuses the copy, confirms it is disabled and not alerting, runs the
retrohunt (waits up to `wait_s`), lists the copy's detections in the window and, with
`attach_to_case`, attaches them (up to 100) to that case, for example the case a threat hunt
created. If the retrohunt is still running, list the detections later with `rule.detections.list`.

### Step 4: Put the findings in a case
- With a case already open (for example the threat hunt's case), pass `attach_to_case`.
- Otherwise create one: `case.create_manual(title=..., reason=..., alert_name=..., evidence_ids=<the
  detection IDs>, confirm=True)`. It is assigned to the caller's SOAR user by default, opens in
  Triage in "Default Environment", and attaches up to 100 detections.

### Step 5: Keep or refresh
Copies are reused by source ID (`curated_copy_source` in `meta`). When Content Hub has a newer
version (`curated_copy_source_updated` is older), `rule.curated_copy.create(update=True)` refreshes
the copy.

## 4. Limits (verified on gus-sdl, 2027-01-02)
- Content Hub: 6,015 curated rules; 5,897 with visible logic, 118 hidden.
- 2,958 visible rules exceed 20 outcome variables. The pruner handles 2,948; 10 are refused (27 to
  38 variables required by the condition and risk score). 298 of 298 sampled pruned copies and 99
  of 99 unpruned copies compiled with `rule.verify` (`verifyRuleText` is rate limited; the
  transport retries 429s).
- A copy retrohunt over 7 days on a disabled copy finished in about 111 seconds.
- End to end (CAMP.26.281, 18 covering rules): 3 hidden, 15 copyable (6 pruned); 5 copies
  retrohunted over 7 days (108 to 142 s each); "Wmic Process Call Create" matched (100 detections
  listed, the listing cap); manual case 28943 created and the detections attached.
- `legacyCases:createManualCase` exists on v1alpha only; `priority` takes the bare enum (`MEDIUM`).
