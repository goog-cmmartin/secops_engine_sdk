---
id: concept.detection_lifecycle
title: Detection lifecycle for custom rules and curated detections
type: concept
applies_to:
- secops_siem
related_features:
- feature.siem.rules_engine
- feature.siem.curated_detections
- feature.siem.data_tables
tags:
- detections
- yara_l
- alerts
- retrohunt
status: stable
description: How custom YARA-L rules and Google curated rule sets move from authoring to
  deployment, testing, monitoring and retirement, which SDK capabilities cover each stage,
  and how execution states (DEFAULT, LIMITED, PAUSED) drive rule health.
generated:
  by: jetski/agent
  at: '2027-01-02T06:40:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-yara-l-best-practices
  resource: https://cloud.google.com/chronicle/docs/detection/yara-l-best-practices
  title: Apply YARA-L 2.0 rule best practices (Google SecOps documentation)
- id: google-secops-rule-quotas
  resource: https://cloud.google.com/chronicle/docs/detection/rule-quotas
  title: Understand rule quotas (Google SecOps documentation)
- id: google-secops-curated-detections
  resource: https://cloud.google.com/chronicle/docs/detection/curated-detections
  title: Manage curated detections (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (rule.*, rule.retrohunt.*, curated_detections.*)
---

# Detection lifecycle for custom rules and curated detections

## 1. Two kinds of detection content
- **Custom rules:** YARA-L 2.0 rules the tenant writes. IDs look like `ru_<uuid>`; a version is
  `ru_<uuid>@v_<seconds>_<nanos>`. Single-event or multi-event (with a `match` window).
- **Curated rule sets:** rule sets Google writes and maintains, grouped in categories. The
  tenant does not edit them; it turns each rule set's **PRECISE** and **BROAD** deployment on or
  off and sets alerting per deployment. Individual curated rules have `ur_` IDs.

On gus-sdl on 2027-01-02 there were 310 custom rules (183 enabled, 127 disabled) and 232
curated rule sets (464 deployments).

## 2. Stages and the SDK capabilities for each

| Stage | Custom rules | Curated rule sets |
|---|---|---|
| Author and check | `rule.verify` (compiler check, no write); `detection.rules.generate` drafts rules from a threat detection opportunity | Not applicable |
| Create or change | `rule.create`, `rule.patch` (writes) | Not applicable |
| Deploy | `rule.deployment.update`: `enabled`, `alerting`, `run_frequency` (write) | `curated_detections.set_deployment`: precision, enabled, alerting (write) |
| Test against history | `rule.retrohunt.run` (write, `confirm=True`), then `rule.retrohunt.get` / `.list` | Not possible: curated rules cannot be retrohunted |
| Monitor | `rule.audit_health`, `rule.decay.audit`, `rule.detections.list`, `rule.detection_series` | `curated_detections.audit_health`, `curated_detections.deployments.list`, `curated_detections.metrics` |
| Tune | Edit the rule (`rule.patch`), then retrohunt | Findings refinements: `curated_detections.refinements.test` (dry run), `.create` (write) |
| Retire | Disable with `rule.deployment.update`, or `rule.delete` | Disable the deployment |

Enabled, alerting and run frequency live on the rule's **deployment**, not on the rule
resource. Read them with `rule.deployment.list` (one call for all rules) or
`rule.deployment.get`.

## 3. Run frequency and quotas
- Enabled rules on gus-sdl on 2027-01-02 ran at: LIVE 71, LIVE_CUSTOMIZABLE 58,
  HOURLY_CUSTOMIZABLE 31, HOURLY 22, USER_DEFINED 1.
- Custom rules count against rule quotas, and multi-event rules cost more capacity than
  single-event rules (see the rule quotas page). `curated_detections.metrics` returns the
  tenant's quota usage and live rule counts.
- Long match windows hold more events in memory and are a common cause of LIMITED and PAUSED
  states (section 7).

## 4. Rules that never fire
A rule that runs but never produces detections may reference a log type the tenant no longer
ingests, a UDM field the parser does not populate, or stale values. Two checks:
- `rule.decay.audit` (90 days by default) flags each rule with one or more of
  BROKEN_COMPILATION, SILENT (live rules only), STALE, UNPOPULATED (fields in the rule with no
  recent values) or HEALTHY. STALE can appear alongside HEALTHY. Telemetry failures are
  reported as TELEMETRY_UNAVAILABLE, not as SILENT.
- `rule.audit_health` marks SILENT_DECAY only for rules in the "Least 10 active rules" chart of
  the Rule Detections Overview dashboard with 0 detections in the last day, so it flags at most
  10 rules. Use `rule.decay.audit` for a full silence review.

## 5. Curated content changes
Google adds, updates and removes curated rules; the SDK has no change feed for them.
`curated_detections.audit_health` lists the 10 newest and 10 oldest curated rules by
`updateTime`, so compare successive runs to see what changed. Check the deployment posture with
`curated_detections.deployments.list` (one bulk call).

## 6. Retrohunts in the SDK (verified on gus-sdl, 2027-01-01)
- `rule.retrohunt.run` uses public v1 `.../rules/{ru_id}/retrohunts` with a `processInterval`. It
  returns operation `oh_<id>` and pins the rule's **current version**. Curated rules (`ur_`) cannot
  be retrohunted. A one-hour window took about 47 s. v1 has no cancel call.
- A detection the live rule already made in the window is not duplicated.
- On rules with alerting on, past retrohunt detections were ALERTING and created while the
  retrohunt ran, so a retrohunt can raise alerts and SOAR cases. Turn alerting off to test
  quietly. The SDK requires `confirm=True` and warns.
- `rule.retrohunt.get` and `.list` report state (RUNNING, DONE, CANCELLED, FAILED), progress and
  the searched and execution windows. Only `rule.retrohunt.get` counts detections
  (`new_detections`, `detections_in_window`), once the retrohunt is DONE.

## 7. Execution states and rule health (verified on gus-sdl, 2027-01-01 and 2027-01-02)
- Each custom rule's deployment has an `executionState`: DEFAULT, LIMITED (throttled for high
  resource usage; may be paused) or PAUSED (stopped for constantly consuming too many resources;
  **no detections** until the rule is edited). On gus-sdl on 2027-01-02: 309 DEFAULT, 1 PAUSED
  (`vt_relationships_file_downloaded_from_url`).
- Execution-error records are kept for a long time (17,546 on 2027-01-01, 17,611 on
  2027-01-02). Counting every error ever recorded marked 76 rules as failing; 75 of them were
  DEFAULT with no error in the last 7 days.
- `rule.audit_health` therefore uses the deployment state first, then errors from the last
  7 days (the workflow's `recent_error_days`; the facade does not expose it), classified by
  message: PAUSED, LIMITED, TIMEOUT, ERROR. Older errors are noted on the finding without making
  it failing (`rules_with_only_old_errors`: 75 on 2027-01-02). PAUSED is a silent detection gap
  and comes first.
- Remediation follows the YARA-L best practices: filter on `metadata.log_type` and
  `metadata.event_type` early, use short match windows, avoid leading-wildcard regexes, exclude
  empty join values, move large inline lists to data tables, then test the edit with a
  retrohunt (alerting off).
