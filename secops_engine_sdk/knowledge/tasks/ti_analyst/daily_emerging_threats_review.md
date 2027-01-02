---
id: task.ti_analyst.daily_emerging_threats_review
title: Review emerging threats daily and route them to triage, hunting and detection
type: task
persona: persona.ti_analyst
trigger:
- scheduled_daily
- on_demand
capabilities_used:
- ti.emerging_threats.assess
- ti.collection.coverage
- curated_detections.deployments.list
- ti.threat_hunt.run
- ti.threat_hunt.get
- detection.tdo.generate
- case.triage
- ti.association.get
- content_hub.rule.get
related_concepts:
- concept.emerging_threats
- concept.detection_lifecycle
related_features:
- feature.siem.curated_detections
evaluation_rules:
  hunt_window_max_days: 30
  hunt_window_buffer_days: 1
  max_hunts_per_review: 3
  max_tdo_drafts_per_review: 2
status: stable
description: Each morning, find which emerging threats touch the tenant, separate new from ongoing,
  group matches by entity, recommend hunt windows from the tenant's own sightings, check the
  covering curated rules, and optionally start hunts and draft detection opportunities.
generated:
  by: jetski/agent
  at: '2027-01-02T10:00:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: sdk-daily-review
  resource: runbooks/threat_intel/daily_emerging_threats_review.py
  title: Daily emerging-threats review runbook
- id: sdk-emerging-threats-concept
  resource: knowledge/concepts/emerging_threats.md
  title: Emerging Threats concept (verdicts, hunts, coverage)
- id: google-secops-emerging-threats
  resource: https://cloud.google.com/chronicle/docs/detection/emerging-threats
  title: Emerging Threats (Google SecOps documentation)
---

# Review emerging threats daily and route them to triage, hunting and detection

## 1. Intent
Answer "which new threats touch us, what changed since yesterday, and what do we do about it?"
in one brief, and hand each item to the right person: triage, the hunter or detection engineering.

## 2. Preconditions
- The organisation's industry and region profile (`ti.collections.filters` lists the values).
  Without it, `assess` never returns GAP.
- The TI analyst toolset (`build_persona_toolset(engine, "ti_analyst")`): hunts run as the caller.

## 3. Procedure

### Step 1: Build the brief
`build_review(engine, industries=..., regions=..., days=1)` then `render_markdown(review)`, or
`python -m secops_engine_sdk.runbooks.threat_intel.daily_emerging_threats_review --industry ... --out brief.md`.
Use `days=3` on Mondays so the weekend's collections are included.

### Step 2: Work the buckets
- **New sightings** (a match last seen in the last 24 hours) first, then **new today**
  (published in the window), then **ongoing** (older matches still without a case).
- Placeholder identities (the null SID S-1-0-0, 0.0.0.0, loopback) are flagged and listed last.
  Collections that matched an IOC but came back with no affected-entity detail are collapsed into
  one line.
- The **entities** table shows which entities account for most matches; triage the entity once
  rather than each collection. The API does not link cases to single entities, so cases are
  listed per collection.
- ACT_NOW: open or triage a case for the affected entities. INVESTIGATE: confirm the listed case
  covers the activity. GAP: detection work. COVERED: check the rule status line.

### Step 3: Hunt with the right window
- The window starts at the tenant's first sighting (or the publish date when nothing matched),
  minus 1 day, and ends now; a hunt covers at most 30 days. Older tenant evidence outside the
  window is reported for a second hunt or a UDM search.
- Dates quoted in the intel are listed for the analyst to confirm; they are never applied.
- Only campaigns can be hunted as campaigns. For operations and reports the brief resolves the
  associated actors and malware to names (`ti.association.get`) to hunt instead.
- `--hunt` starts up to 3 hunts for ACT_NOW campaigns (`--hunt-alias` to choose). Each creates a
  SOAR case at once and runs 1 to 2 hours; check with `ti.threat_hunt.get`. A hunt with no findings
  leaves an empty case open: close it.

### Step 4: Check the covering rules
- Each covering curated rule shows its rule set, precision, whether it is enabled and alerting,
  and whether its logic is visible in Content Hub.
- Disabled: ask detection engineering to enable the rule set (`curated_detections.set_deployment`).
  Enabled without alerting: detections are recorded silently; review or turn alerting on.
- Live rules do not look back, and curated rules cannot be retrohunted through the API. History
  before enablement is covered by the hunt; rules with visible logic can be retrohunted through a
  disabled custom copy (`rule.curated_copy.retrohunt`, see
  `task.detection_engineer.retrohunt_curated_rules`), attaching any detections to the hunt's case.

### Step 5: Draft detection opportunities (optional)
`--draft-tdo` drafts TDOs for up to 2 GAP collections from a short input (title, description,
associated tools; at most 1,500 characters). TDOs are LLM output: review them before synthetic
events or rule drafting.

## 4. Limits (verified on gus-sdl, 2027-01-02)
- A review takes about 35 seconds (assess about 25 s plus the rule catalogue: Content Hub's
  6,015 rules and 464 rule set deployments).
- The `curatedRules` list (717 rules) misses many rules Emerging Threats cites (201 of 371); the
  Content Hub list is the catalogue. 14 of 371 cited rules were in neither.
- Of the covering rules cited that day, 311 were enabled but only 135 alerting.
- A 31-day hunt (th-28935) was accepted and succeeded with no findings; the SDK now caps hunts at
  30 days, the limit the SecOps UI states.
- A TDO draft from 879 characters gave 7 TDOs in about 25 seconds.
