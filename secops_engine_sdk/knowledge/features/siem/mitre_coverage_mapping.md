---
id: feature.siem.mitre_coverage_mapping
title: MITRE ATT&CK coverage mapping and gap analysis
type: feature
platform: secops_siem
sdk_capabilities:
- mitre.list_threat_profiles
- mitre.sync_cache
- mitre.analyze_coverage
- mitre.get_technique_rules
- mitre.generate_report
mcp_tools:
- list_mitre_threat_profiles
- sync_mitre_rules_cache
- analyze_mitre_coverage
- get_technique_rules
- generate_mitre_report
related_concepts:
- concept.detection_lifecycle
status: stable
description: How the SDK maps custom and curated rules to MITRE ATT&CK techniques, scores
  coverage against a threat profile, separates visibility gaps from detection gaps, and
  the limits of that score.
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

# MITRE ATT&CK coverage mapping and gap analysis

## 1. Scope
The SDK computes its own ATT&CK coverage view from the tenant's rules and ingested log types.
It is separate from the MITRE dashboard in Google SecOps (see sources); the two can disagree.

Bundled data (`engine/data/mitre/`): ATT&CK Enterprise v18.1 (691 techniques and
sub-techniques, 14 tactics), five threat profiles and a log-type-to-tactic visibility map.
Threat profiles: `global_baseline` (default), `financial_services`, `cloud_native`,
`ransomware_defense`, `eu_public_finance`. An unknown profile ID falls back to
`global_baseline`.

## 2. Capabilities

| Capability | What it does | Writes |
|---|---|---|
| `mitre.list_threat_profiles` | Lists the bundled profiles | None |
| `mitre.sync_cache` | Reads all custom rules (FULL view) and curated rules, extracts technique IDs, saves one record per rule to the evidence store | Evidence store only (not the tenant) |
| `mitre.analyze_coverage` | Scores cached rules and recent ingestion against a profile | Saves the assessment, and syncs the cache first if it is empty, unless `persist=False` |
| `mitre.get_technique_rules` | Cached rules mapped to one technique | None; needs an evidence store |
| `mitre.generate_report` | Markdown report from an assessment | Runs `mitre.analyze_coverage` with `persist=True` when no `assessment` is passed |

The evidence store is Firestore when a Google Cloud project resolves and Firestore is
reachable (opening it writes a connectivity-check document), otherwise local files under the
SDK state root; `SECOPS_DISABLE_FIRESTORE=1` forces local files. To stay read-only for the tenant, call `mitre.analyze_coverage(persist=False)`
on an already-populated cache and pass its result to `mitre.generate_report(assessment=...)`.
With Firestore, opening the store (also done by `mitre.get_technique_rules`) still writes the
connectivity-check document; set `SECOPS_DISABLE_FIRESTORE=1` to avoid it.

## 3. How the analysis works
- **Technique extraction:** regex `T\d{4}(\.\d{3})?` over each custom rule's display name, text,
  tags and metadata (including `mitre_attack_technique`, `technique_id`, `technique`,
  `mitre_technique` keys). IDs not in the catalogue are dropped, except an unknown sub-technique whose parent technique is in
  the catalogue, which is kept. Curated rules use their
  published techniques, read from Content Hub featured content rules, falling back to the
  curated rules list.
- **Visibility:** one dashboard query lists log types ingested in the window (`time_unit`,
  `time_value`; default 7 days). Log types are matched by regex to EDR, IDENTITY, CLOUD or
  NETWORK, and each category maps to a set of tactics.
- **Score:** sum of the profile's risk weight (default 1) for every covered technique, plus 0.5
  for each technique covered by more than one rule, divided by the profile's
  `relevant_techniques`, capped at 100.
- **Gaps:** visibility gaps are tactics with no matching telemetry; detection gaps are tactics
  with no rule; blind tactics are both. Critical technique gaps are the profile's high-risk
  techniques with no rule. Fragile techniques have exactly one rule.

## 4. Limits (from reading the code, not verified live)
- Disabled rules count as coverage. The custom rule resource has no enabled field, so synced
  custom rules default to enabled, and the score does not filter on it either. Cross-check with
  `rule.deployment.list` and `curated_detections.deployments.list` before trusting a covered
  technique.
- Curated rule enablement comes from the catalogue record, not the tenant's deployments.
- If the curated rule fetch fails, the sync logs a warning and continues with custom rules only.
  If the ingestion query fails, it logs a warning and every tactic becomes a visibility gap.
  Check the log or the `log_sources_count` in the assessment provenance.
- A technique ID mentioned anywhere in a rule (for example in a comment) counts as coverage.

The capabilities were not run live in this refresh: `mitre.sync_cache` writes to the evidence
store, and `mitre.analyze_coverage(persist=False)` on an empty cache scores 0 rules.
