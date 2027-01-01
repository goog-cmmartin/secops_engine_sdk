---
id: concept.detection_lifecycle
title: YARA-L Rule Engine & Curated Detections Lifecycle
type: concept
applies_to:
- secops_siem
related_features:
- feature.siem.rules_engine
- feature.siem.curated_detections
tags:
- detections
- yara_l
- alerts
status: stable
description: YARA-L Rule Engine & Curated Detections Lifecycle (concept reference
  in Google SecOps).
generated:
  by: process:secops-sdk-v1
  at: '2026-09-20T00:00:00Z'
verified:
- by: human:secops-architect
  at: '2026-09-21T12:00:00Z'
stale_after: '2027-01-01T00:00:00Z'
sources:
- id: google-secops-docs
  resource: https://cloud.google.com/chronicle/docs
  title: Google SecOps Official Documentation
---

# YARA-L Rule Engine & Curated Detections Lifecycle

## 1. Overview & Mental Model
Google SecOps provides two detection tiers:
1. **Customer-Authored YARA-L Rules:** Custom rules supporting single-event matching and multi-event sliding window correlations.
2. **Google Curated Detections:** Vendor-maintained rule packs maintained by Mandiant and Google threat intelligence teams, mapped to MITRE ATT&CK.

## 2. Rule Execution States & Scheduling
- **Frequency:** Live rules run on recurring schedules (e.g., 10 minutes, hourly, daily).
- **Execution Latency:** Multi-event correlation rules with wide sliding windows (`match` variables over 24-48 hours) consume higher execution capacity.
- **Zero-Match Rules:** Rules that evaluate continuously but generate zero alerts over long periods may be misconfigured, referencing retired log types, or missing prerequisite UDM fields.

## 3. Curated Rule Drift & Retrenchment
Google regularly updates curated packs—deploying new detections for emerging threat campaigns and retiring rules that generate excessive false positives or have been superseded. SOC engineering teams must monitor weekly curated drift to ensure coverage remains stable.

## Retrohunts in the SDK (verified on gus-sdl, 2027-01-01)
- `rule.retrohunt.run` uses public v1 `…/rules/{ru_id}/retrohunts` with a `processInterval`. It
  returns operation `oh_<id>` and pins the rule's **current version**. Curated rules (`ur_`) cannot
  be retrohunted. A one-hour window took about 47 s. v1 has no cancel call.
- A detection the live rule already made in the window is not duplicated.
- On rules with alerting on, past retrohunt detections were ALERTING and created while the
  retrohunt ran, so a retrohunt can raise alerts and SOAR cases. Turn alerting off to test
  quietly. The SDK requires `confirm=True` and warns.
- `rule.retrohunt.get` and `.list` report state (RUNNING, DONE, CANCELLED, FAILED), progress, the
  searched and execution windows, and, once done, how many detections the retrohunt created.

## Execution states and rule health (verified on gus-sdl, 2027-01-01)
- Each custom rule's deployment has an `executionState`: DEFAULT, LIMITED (throttled for high
  resource usage; may be paused) or PAUSED (stopped for constantly consuming too many resources;
  **no detections** until the rule is edited). On gus-sdl: 309 DEFAULT, 1 PAUSED.
- Execution-error records are kept for a long time (17,546 on gus-sdl). Counting every error ever
  recorded marked 76 rules as failing; 75 of them were DEFAULT with no error in the last 7 days.
- `rule.audit_health` therefore uses the deployment state first, then errors from the last
  `recent_error_days` (default 7), classified by message: PAUSED, LIMITED, TIMEOUT, ERROR. Older
  errors are noted on the finding without making it failing. PAUSED is a silent detection gap and
  comes first. Remediation follows the YARA-L best practices: filter on log_type and event_type
  early, short match windows, no leading-wildcard regexes, exclude empty join values, use data
  tables, then test the edit with a retrohunt (alerting off).
