---
id: feature.siem.rules_engine
title: YARA-L detection rules engine
type: feature
platform: secops_siem
sdk_capabilities:
- rule.list
- rule.get
- rule.verify
- rule.create
- rule.patch
- rule.delete
- rule.revisions
- rule.deployment.list
- rule.deployment.get
- rule.deployment.update
- rule.errors
- rule.detections.list
- rule.detection_series
- rule.decay.telemetry
- rule.case_environments
- rule.retrohunt.run
- rule.retrohunt.get
- rule.retrohunt.list
- rule.audit_health
- rule.decay.audit
mcp_tools:
- list_rules
- get_rule
- verify_rule_text
- create_rule
- patch_rule
- delete_rule
- list_rule_revisions
- list_rule_deployments
- get_rule_deployment
- update_rule_deployment
- list_rule_errors
- list_rule_detections
- get_rule_detection_series
- get_rule_detection_counts
- get_rule_case_environments
- run_retrohunt
- get_retrohunt
- list_retrohunts
- audit_rule_health
- audit_rule_decay
related_concepts:
- concept.detection_lifecycle
status: stable
description: Custom YARA-L rules in Google SecOps through the SDK - rule text, deployments
  (enabled, alerting, run frequency, execution state), execution errors, detections,
  retrohunts and the rule health audit.
generated:
  by: jetski/agent
  at: '2027-01-02T06:40:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-yara-l-overview
  resource: https://cloud.google.com/chronicle/docs/detection/yara-l-2-0-overview
  title: Single and multiple event rules in YARA-L (Google SecOps documentation)
- id: google-secops-rules-editor
  resource: https://cloud.google.com/chronicle/docs/detection/manage-all-rules
  title: Edit rules in the Rules Editor (Google SecOps documentation)
- id: google-secops-yara-l-best-practices
  resource: https://cloud.google.com/chronicle/docs/detection/yara-l-best-practices
  title: Apply YARA-L 2.0 rule best practices (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (rule.*)
---

# YARA-L detection rules engine

## 1. Scope
Custom YARA-L 2.0 rules: their text and versions, their deployments, execution errors,
detections and retrohunts. Curated rule sets are covered in `feature.siem.curated_detections`;
the lifecycle is in `concept.detection_lifecycle`.

Rule IDs: `ru_<uuid>` (latest version), `ru_<uuid>@v_<seconds>_<nanos>` (one version),
`ru_<uuid>@-` (all versions, accepted by `rule.detections.list`). Most methods also accept the
full `.../rules/...` resource name.

## 2. Reads

| Capability | What it returns | Notes |
|---|---|---|
| `rule.list` | Custom rules | One page (100) by default; `all_pages=True` reads all; `filter_expr`, `view`. The rule resource carries no enabled, alerting or run frequency |
| `rule.get` | One rule with its YARA-L text | `view="FULL"` by default |
| `rule.verify` | Compiler result for rule text | No write. `validate_rule` is an alias |
| `rule.revisions` | Version history of one rule | |
| `rule.deployment.list` | Enabled, alerting, run frequency and `executionState` for every rule | Use this instead of per-rule `rule.deployment.get` calls |
| `rule.errors` | Execution errors | The API has no time filter. `since` filters on the error's end time and reads all pages |
| `rule.detections.list` | Detections of one custom rule | `start_time`/`end_time`, `alert_state` (ALERTING or NOT_ALERTING), `max_results` (100). UDM event references only with `include_events=True` (about 8 KB per detection). Curated `ur_` IDs are rejected |
| `rule.detection_series` | Per-rule detection counts by hour or day | One dashboard query |
| `rule.decay.telemetry` | Per-rule detection counts over `lookback_days` (90) | Raises on query failure; an empty result means nothing fired |
| `rule.case_environments` | Distinct SOAR cases per rule and SOAR environment | One dashboard query |
| `rule.retrohunt.get` / `.list` | Retrohunt state, progress, windows, pinned version | Detection counts (`new_detections`, `detections_in_window`) only from `.get`, once DONE |

## 3. Writes
All change the tenant and need approval under the persona guardrails:
- `rule.create(rule_text)`, `rule.patch(rule_id, rule_text)`, `rule.delete(rule_id)`.
- `rule.deployment.update(rule_id, enabled, alerting, run_frequency)`.
- `rule.retrohunt.run(rule, hours | start_time+end_time, confirm=True, wait_s=120)`: runs the
  current version over a past window; waits up to `wait_s` (at most 600). On a rule with
  alerting on, retrohunt detections can raise alerts and SOAR cases. Turn alerting off first to
  test quietly.

## 4. Rule health audit (`rule.audit_health`)
Reads every rule, deployment and execution error, the per-rule detection counts for the last
day, the Rule Detections Overview and Rule Observability dashboards, and (by default) every
curated rule set deployment. Each custom rule gets one status, checked in this order:

| Status | Condition |
|---|---|
| UNKNOWN | No deployment record, so enabled and alerting are unknown |
| DISABLED | Deployment not enabled |
| EXECUTION_ERROR | Deployment `executionState` is PAUSED or LIMITED, or the rule logged errors in the last 7 days. `execution_issue` says PAUSED, LIMITED, TIMEOUT or ERROR, and the finding carries remediation steps |
| HIGH_LATENCY | Ingestion-to-detection latency from the Rule Observability dashboard above `latency_threshold_min` (30). The SDK reads the value as minutes; the unit is not independently verified |
| SILENT_DECAY | Rule is in the dashboard's "Least 10 active rules" chart and had 0 detections in the last day |
| MISCONFIGURED_ALERTING | Enabled with alerting off. This can be intentional (for example a rule used only as a signal) |
| HEALTHY | None of the above |

Curated rule sets are HEALTHY when any precision is enabled, otherwise DISABLED. If the
deployment list can't be read, no curated findings are returned, `curated_available` is False
and the error is in `telemetry_errors` (the workflow docstring says UNKNOWN; the code returns
none).
`rule.audit_health` does not recompile rules; use `rule.verify` or `rule.decay.audit` for
compilation checks. `error_lookback_days` (default None, the full history) limits which errors
are read at all. Telemetry failures go to `telemetry_errors` with `*_available` flags instead of
being reported as healthy.

On gus-sdl on 2027-01-02 the audit took about 40 s and returned 542 findings (310 custom
rules, 232 curated rule sets): 349 HEALTHY, 174 DISABLED (127 custom, 47 curated), 13
HIGH_LATENCY, 5 MISCONFIGURED_ALERTING, 1 EXECUTION_ERROR (PAUSED:
`vt_relationships_file_downloaded_from_url`, 1,171 errors in the last 7 days), 0 SILENT_DECAY,
0 UNKNOWN. All telemetry sources were available.

## 5. Other rule capabilities
Not re-verified in this refresh:
- `rule.decay.audit`: compilation breakage, silence, staleness and unpopulated UDM fields over
  90 days, with a decay priority score.
- `rule.audit`, `rule.conflict.audit`, `rule.conflict.batch_audit`, `rule.similarity.search`,
  `rule.embeddings.sync`: rule overlap and similarity using text embeddings and the evidence
  store.
- `detection.tdo.generate`, `detection.rules.generate`, `detection.synthetic_events.generate`:
  generate rule drafts and test events from threat text. Nothing is created in the tenant.
  `detection.coverage.evaluate` ingests the synthetic events into the tenant.
