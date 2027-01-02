---
id: feature.siem.curated_detections
title: Google curated detections and detection tuning
type: feature
platform: secops_siem
sdk_capabilities:
- curated_detections.search_rulesets
- content_hub.rule.get
- rule.curated_copy.prepare
- rule.curated_copy.create
- rule.curated_copy.retrohunt
- curated_detections.rulesets.list
- curated_detections.get_ruleset
- curated_detections.rules.list
- curated_detections.get_rule
- curated_detections.deployments.list
- curated_detections.metrics
- curated_detections.set_deployment
- curated_detections.audit_health
- curated_detections.refinements.list
- curated_detections.refinements.test
- curated_detections.refinements.create
- curated_detections.refinements.delete
- curated_detections.tuning.top_noisy_rules
- curated_detections.tuning.entity_cardinality
- curated_detections.tuning.case_history
- curated_detections.tuning.samples
- curated_detections.tuning.diagnose
- curated_detections.tuning.synthesize
mcp_tools:
- search_curated_rulesets
- list_curated_rulesets
- get_curated_ruleset
- list_curated_rules
- get_curated_rule
- list_curated_rule_set_deployments
- get_curated_detection_metrics
- set_curated_ruleset_deployment
- audit_curated_detections_health
- list_findings_refinements
- test_findings_refinement
- create_findings_refinement
- delete_findings_refinement
- find_top_noisy_rules
- analyze_entity_cardinality
- cross_reference_rule_cases
- sample_detection_events
- tune_detection
- synthesize_detection_tuning
related_concepts:
- concept.detection_lifecycle
status: stable
description: Google curated rule sets through the SDK - catalogue, PRECISE and BROAD
  deployments, the curated health audit, findings refinements (exclusions) and the
  detection tuning workflows.
generated:
  by: jetski/agent
  at: '2027-01-02T06:40:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-curated-detections
  resource: https://cloud.google.com/chronicle/docs/detection/curated-detections
  title: Manage curated detections (Google SecOps documentation)
- id: google-secops-use-curated-detections
  resource: https://cloud.google.com/chronicle/docs/detection/use-curated-detections
  title: Apply curated detections (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (curated_detections.*)
---

# Google curated detections and detection tuning

## 1. Scope
Curated rule sets are written and maintained by Google. The tenant cannot edit their logic. It
controls, per rule set, a **PRECISE** and a **BROAD** deployment (each enabled or not, alerting
or not) and can suppress known-good matches with findings refinements. Custom rules are in
`feature.siem.rules_engine`.

On gus-sdl on 2027-01-02 (`curated_detections.deployments.list`): 232 rule sets, 464
deployments. PRECISE: 180 enabled and alerting, 5 enabled without alerting, 47 disabled.
BROAD: 184 enabled, none alerting, 48 disabled. There were 0 findings refinements.

## 2. Catalogue and deployments (reads)

| Capability | Use |
|---|---|
| `curated_detections.deployments.list` | Every rule set's BROAD and PRECISE deployment in one bulk call, with display names. Use this for posture |
| `curated_detections.search_rulesets` | Filter rule sets by text, category, MITRE tactic or technique, log source |
| `curated_detections.rulesets.list` | Raw rule set list with paging (`all_pages`, `category_id`) |
| `curated_detections.get_ruleset` | One rule set by ID, resource name or title (exact or unique substring; ambiguity raises): deployments, member rules, detection count. `include_rules=False` skips the slow member-rule scan |
| `curated_detections.rules.list` | Individual curated rules. Slow endpoint (about 20 s per page per the code); cache results |
| `curated_detections.get_rule` | One curated rule: MITRE techniques, known false positives, YARA-L text |
| `curated_detections.metrics` | Detection counts by rule set for a window, plus tenant rule quotas |

Curated rules cannot be retrohunted, and `rule.detections.list` rejects curated `ur_` IDs. To search history with a curated rule, copy its Content Hub logic into a disabled custom rule and retrohunt the copy: `rule.curated_copy.retrohunt` (outcome section pruned to the 20-variable custom-rule limit; 118 of 6,015 Content Hub rules hide their logic and cannot be copied). See `task.detection_engineer.retrohunt_curated_rules`.

## 3. Curated health audit (`curated_detections.audit_health`)
`days` (7) sets the metrics window. With `scan_deployments=True` it reads each rule set's
deployments one by one, which is slower than `curated_detections.deployments.list`. Findings:

| Code | Severity | Meaning |
|---|---|---|
| BROAD_ALERTING_ENABLED | HIGH | BROAD deployment enabled with alerting on |
| BROAD_ENABLED_PRECISE_DISABLED | MEDIUM | BROAD on, PRECISE off |
| DEPLOYMENT_FETCH_FAILED | MEDIUM | A rule set's deployments could not be read |
| METRICS_TIMEOUT_DEGRADED | MEDIUM | Detection metrics failed; inventory still audited |
| HIGH_FIRING_VOLUME | LOW | More than 500 detections in the window with alerting on |
| EMPTY_ENABLED_RULESET | INFO | Enabled rule set with 0 member rules |

It also returns quota usage, top firing rule sets, category and log source coverage, and the
10 newest and 10 oldest curated rules by `updateTime`. The full audit was not run live in this
refresh; the deployment counts above show no BROAD deployment alerting on gus-sdl on
2027-01-02, so BROAD_ALERTING_ENABLED would not fire there.

## 4. Writes
Need approval under the persona guardrails:
- `curated_detections.set_deployment(ruleset_id_or_title, precision="PRECISE", enabled, alerting)`.
- `curated_detections.refinements.create(display_name, query, curated_rule_ids)` and
  `.refinements.delete(refinement_id)`. A refinement without rule IDs is sent with no
  `detectionExclusionApplication`; its scope was not verified.

## 5. Tuning noisy detections
Reads and dry runs, in the usual order:
1. `curated_detections.tuning.top_noisy_rules` (7 days, top 20): ranks custom and curated rules
   by detections, with alert state.
2. `curated_detections.tuning.entity_cardinality` (14 days): top values of IPs, hostnames, users,
   processes and DNS names for one rule.
3. `curated_detections.tuning.samples` (14 days): correlated user, command, host and IP tuples.
4. `curated_detections.tuning.case_history` (90 days): SOAR cases from the rule, with
   resolutions, root causes and environment (`environment` filters by exact name).
5. `curated_detections.refinements.test` (14 days): dry-runs an exclusion query against past
   detections of the given curated rule IDs and reports the suppression ratio.

`curated_detections.tuning.diagnose` runs steps 2, 4 and 5 end to end, and
`curated_detections.tuning.synthesize` proposes multi-factor exclusions or rule patches and
checks patches with `rule.verify`. Both declare no side effects: they do not create
refinements or patch rules. Applying a proposal is a separate, approved write. None of the
tuning capabilities were run live in this refresh.
