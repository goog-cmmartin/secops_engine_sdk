---
id: task.detection_engineer.audit_mitre_coverage
title: Audit MITRE ATT&CK coverage and gaps
type: task
persona: persona.detection_engineer
trigger:
- scheduled_weekly
- on_demand
- threat_profile_change
capabilities_used:
- mitre.list_threat_profiles
- mitre.sync_cache
- mitre.analyze_coverage
- mitre.get_technique_rules
- mitre.generate_report
- rule.deployment.list
- curated_detections.deployments.list
- curated_detections.search_rulesets
related_concepts:
- concept.detection_lifecycle
related_features:
- feature.siem.mitre_coverage_mapping
- feature.siem.rules_engine
- feature.siem.curated_detections
evaluation_rules:
  min_coverage_score: 65.0
  max_blind_tactics: 0
  max_critical_technique_gaps: 0
status: stable
description: Score the tenant's custom and curated rules against a MITRE ATT&CK threat
  profile, confirm that covering rules are actually enabled, and route visibility gaps,
  detection gaps and single-rule techniques to the right owner.
generated:
  by: jetski/agent
  at: '2027-01-02T06:40:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: mitre-attack-enterprise
  resource: https://attack.mitre.org/
  title: MITRE ATT&CK Enterprise Matrix
- id: google-secops-mitre-dashboard
  resource: https://cloud.google.com/chronicle/docs/detection/mitre-dashboard
  title: Monitor threat coverage (MITRE) (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (mitre.*)
---

# Audit MITRE ATT&CK coverage and gaps

## 1. Intent
Find the tactics and techniques the tenant cannot see (no telemetry) or does not detect (no
rule), and the techniques that depend on a single rule, for the threat profile that fits the
organisation.

## 2. Preconditions
- The detection engineer toolset. `mitre.sync_cache` and `mitre.analyze_coverage` (with the
  default `persist=True`) write to the SDK evidence store, not to the tenant: Firestore when a
  project resolves and is reachable, otherwise local files under the state root.
- How the score is computed and its limits are in `feature.siem.mitre_coverage_mapping`. Read
  section 4 there before reporting a score.

## 3. Procedure

### Step 1: Pick the profile
`mitre.list_threat_profiles` lists `global_baseline`, `financial_services`, `cloud_native`,
`ransomware_defense` and `eu_public_finance`. Use `global_baseline` if none fits.

### Step 2: Refresh the rule cache
`mitre.sync_cache()` reads all custom rules and the curated rule catalogue and stores each
rule's technique IDs (`force_refresh` is accepted but currently has no effect). Check the
returned `custom_rules_count` and `curated_rules_count`: a curated count of 0 usually means the
curated fetch failed (it only logs a warning), and coverage will then be custom-only.

### Step 3: Analyse
`mitre.analyze_coverage(profile_id=..., time_value="7")`. Check the assessment provenance:
`log_sources_count` of 0 means the ingestion query failed and every tactic shows as a
visibility gap. The result lists blind tactics, visibility gaps, detection gaps, critical
technique gaps (profile high-risk techniques with no rule) and fragile techniques (one rule).

### Step 4: Confirm covering rules are live
The score counts disabled rules. For each critical or fragile technique, call
`mitre.get_technique_rules(technique_id)` and check the listed rules against
`rule.deployment.list` (custom) and `curated_detections.deployments.list` (curated). A
technique whose only rules are disabled is a detection gap. For uncovered techniques,
`curated_detections.search_rulesets(mitre_technique=...)` shows whether a curated rule set
covers it.

### Step 5: Report
Call `mitre.generate_report(assessment=<result of step 3>)`. Without `assessment` it runs the
analysis again and saves it.

### Step 6: Evaluate

| Result | Condition |
|---|---|
| Passing | Score at least 65, no blind tactics, no critical technique gaps after step 4 |
| Warning | Score 50 to 65, or more than 10 fragile techniques |
| Critical | Any blind tactic, or a critical technique with no enabled rule |

These thresholds are local policy values, not Google or MITRE benchmarks.

## 4. Remediation and escalation
- **Visibility gaps:** hand the missing telemetry category (EDR, IDENTITY, CLOUD, NETWORK) to
  the ingestion specialist (`persona.ingestion_specialist`).
- **Detection gaps:** first check for a curated rule set to enable (an approved
  `curated_detections.set_deployment`); otherwise draft a custom rule (`detection.rules.generate`
  can produce drafts), `rule.verify` it, and create it with approval.
- **Fragile techniques:** add a second, independent rule where the technique is high risk in
  the profile.

## 5. Verification status
Not run live on gus-sdl in this refresh: the sync writes to the evidence store, and there was
no populated cache to analyse read-only. The procedure and limits come from reading
`engine/workflows/mitre_attack.py` and `engine/mitre_catalog.py`.
