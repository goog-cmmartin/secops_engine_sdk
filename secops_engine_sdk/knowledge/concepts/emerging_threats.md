---
id: concept.emerging_threats
title: Emerging Threats (GTI threat collections) and how to query them
type: concept
applies_to:
- secops_siem
related_features:
- feature.siem.curated_detections
tags:
- threat-intelligence
- emerging-threats
- gti
- campaigns
- iocs
status: stable
description: What Emerging Threats entries are, the three ID forms, the silent-filter trap,
  tenant impact, campaign coverage and bulk IOC lookup, as verified on a live tenant.
generated:
  by: jetski/agent
  at: '2027-01-01T18:55:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: chronicle-v1beta-threat-collection
  resource: https://github.com/googleapis/googleapis/tree/master/google/cloud/chronicle/v1beta
  title: Chronicle API v1beta protos (threat_collection, coverage_details, ioc)
---

# Emerging Threats

## 1. What they are
The Emerging Threats page lists **threat collections** from Google Threat Intelligence (GTI):
**campaigns** (for example CAMP.26.273), **reports** (full text plus an executive summary) and
**operations** (OP.26.xxxx). Each carries a description, targeted industries and regions,
and associations to threat actors and malware families. On gus-sdl on 2027-01-01 there
were 574 campaigns, 499 reports and over 1200 operations. New per week, by create time:
about 14 campaigns, 5 reports and 31 operations. Operations carry no
`threatCollectionType`; the SDK labels them OPERATION.

## 2. Three IDs
- **GTI ID** `campaign--<uuid>`: used by IOC match metadata and the coverage filter.
- **Alias** `CAMP.26.273`: shown in the UI and used by threat hunts.
- **Resource name** `projects/.../threatCollections/campaign--<uuid>`.
The SDK accepts any of them (`ti.collection.get` resolves aliases by free-text search).

## 3. The silent-filter trap
The list API **ignores filters it does not understand and returns unfiltered results**:
quoted booleans (`has_ioc_matches:"true"`), `display_name:"x"`, and `update_time >` were all
ignored, and so is `orderBy`: results always come back newest **created** first. An
**empty filter returns campaigns only**; the SDK always names the types it wants. What works: filter-set keys with quoted values (`targeted_industry:"Financial
Services"`), booleans unquoted (`has_ioc_matches:true`, 42 collections, all with tenant
matches), and a quoted free-text literal. The SDK builds filters only from the tenant's
filter set (`ti.collections.filters`) and raises on unknown values. Recency means **created**
in the last N days (`created_within_days`), checked client-side with an early stop: about
half the catalogue is updated every week, so update time does not mean new. Never pass raw filter strings from an agent.

## 4. Does it apply to us?
- `ti.collections.tenant_impact`: IOC match count per collection (200 per call), and for
  matched collections the **affected assets and users** with UEBA risk score, detections
  and the matched IOC. CAMP.26.273 on gus-sdl: 1 matched MD5, 3 IPs, risk 95.
- `ti.collection.coverage`: covering curated rules with tactics (the UI's "Rules 12/12").
  The coverage filter is the bare GTI ID, quoted.
- Was it detected? Search cases by the affected entities: CAMP.26.273's IPs were in case
  28522, "ATI Active Breach Rule Match for File IoCs".

## 5. Indicators
`ti.iocs.find` looks up to 1000 hashes, IPs and domains in GTI in one call. Results are **not
returned in request order** and unknown values come back empty, so the SDK matches by value.
A found IOC is not necessarily malicious in context (`google.com` has 99 associations).

## 6. Related
`ti.association.get` gives the actor or malware profile (UNC7455 for CAMP.26.273);
`ti.collections.related` lists campaigns or reports for an IOC, actor or collection.
Threat hunts: see section 8.

## 7. The daily assessment (`ti.emerging_threats.assess`)
One call answers "does this apply to us, are we covered, what next". Two groups of
candidates:
- **Matched:** collections of any type and any age with tenant IOC matches. The date that
  matters is when the match was last seen, not when the collection was written (Log4j,
  GLOBAL.21.005, matched today). Ranked by last sighting; `max_collections` (40) keeps the
  most recent.
- **New:** collections **created** in the last `days` days that target the given
  industries or regions. Campaigns and reports by default; `types` adds operations. Always
  assessed, because there are few (Financial Services or US: 15 in 7 days on gus-sdl).

For each: tenant impact, covering rule count, and a case search. The case search tries the
**matched IOC value first** (an ATI rule match case contains the IOC), then the affected
entities. On gus-sdl, case 28522 holds CAMP.26.273's affected hosts but not its MD5 as a
case entity, so the entity search is what finds it. The budget (`max_case_searches`, default 40) is shared round-robin so every
matched collection gets its IOC searched before any collection gets a second value.

Verdicts are **defined by the SDK**, not the API. Each item carries the facts and a reason.

| Verdict | Rule |
|---|---|
| ACT_NOW | Tenant IOC matches, values were searched, no case found |
| INVESTIGATE | Tenant IOC matches and a case exists (cases listing the IOC as an entity come first; entity-only cases are named as such), or the case status could not be checked |
| GAP | Targets the profile, no matches, zero covering rules, no lookup errors. Campaigns and operations only |
| COVERED | Covering curated rules exist, no matches |
| MONITOR | Everything else, including reports without matches: curated coverage is not published for reports (0 of the 40 newest had rules, against 28 of 40 campaigns and 13 of 40 operations) |

"Case status unknown" happens when the API returns IOC matches but no affected-entity detail
(17 of 42 matched collections on gus-sdl on 2027-01-01; `fetchEntityMetadata` takes no time
window), when the case search budget runs out, or when every search fails. These items are
INVESTIGATE, never ACT_NOW. Suggested next steps may name `ti.threat_hunt.run`, the
campaign hunt capability.

## 8. Threat hunts (`ti.threat_hunt.run`, `ti.threat_hunt.get`)
A Gemini threat hunt searches the tenant's data for a **campaign** (alias, for example
CAMP.26.273; the SDK resolves GTI IDs to the alias), **actor**, **malware**, MITRE
**technique** or **tool** over a time window (default 7 days, at most 30: the SecOps UI states "30 days is the maximum time window for a hunt"; the early preview allowed 7).
- It needs a SOAR **environment**, which decides where the result case is created (default
  "Default Environment", a system environment on every tenant), and a **SOAR user** (default
  the caller, and pinned to the caller in the Hunter and TI analyst agent toolsets; resolved by
  `identity.caller` from the verified ADC email to the SOAR user
  GUID). Without an environment the API returns 400; without a user, 500.
- v1alpha only, with the project number.
- It creates case `<n>` at once ("Threat Hunt for Campaign CAMP.26.273") and returns
  operation `th-<n>`. The SDK reads the case ID from the operation ID and checks the case
  title before reporting it.
- It runs 1-2 hours (th-28856 on gus-sdl: up to about 64 minutes), then the operation is
  SUCCEEDED. A hunt that finds nothing succeeds with an empty case: `ti.threat_hunt.get`
  reports "no findings". Its response names the case in a UUID form the cases API rejects.
- The SDK never waits for a hunt: `run` returns once the case exists; poll `get` later.
- Custom-intel hunts and hunt automations are not in the SDK (internal and v1alpha-only).
