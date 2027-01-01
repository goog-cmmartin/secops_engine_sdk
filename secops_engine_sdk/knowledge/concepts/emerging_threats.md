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
  at: '2027-01-01T18:10:00Z'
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
and associations to threat actors and malware families. gus-sdl had 574 collections on
2027-01-01.

## 2. Three IDs
- **GTI ID** `campaign--<uuid>`: used by IOC match metadata and the coverage filter.
- **Alias** `CAMP.26.273`: shown in the UI and used by threat hunts.
- **Resource name** `projects/.../threatCollections/campaign--<uuid>`.
The SDK accepts any of them (`ti.collection.get` resolves aliases by free-text search).

## 3. The silent-filter trap
The list API **ignores filters it does not understand and returns unfiltered results**:
quoted booleans (`has_ioc_matches:"true"`), `display_name:"x"`, and `update_time >` were all
ignored. What works: filter-set keys with quoted values (`targeted_industry:"Financial
Services"`), booleans unquoted (`has_ioc_matches:true`, 42 collections, all with tenant
matches), and a quoted free-text literal. The SDK builds filters only from the tenant's
filter set (`ti.collections.filters`) and raises on unknown values; recency is checked
client-side. Never pass raw filter strings from an agent.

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
Threat hunts on a campaign, actor, malware, technique or tool run for 1-2 hours and create a
SOAR case; they need a SOAR environment and the caller's SOAR user (its GUID).

## 7. The daily assessment (`ti.emerging_threats.assess`)
One call answers "does this apply to us, are we covered, what next". Candidates are every
collection with tenant IOC matches plus collections updated in the last `days` days that
target the given industries or regions (matched first, capped by `max_collections`). For
each: tenant impact, covering rule count, and a case search. The case search tries the
**matched IOC value first** (an ATI rule match case contains the IOC), then the affected
entities. On gus-sdl, case 28522 holds CAMP.26.273's affected hosts but not its MD5 as a
case entity, so the entity search is what finds it. The budget (`max_case_searches`, default 40) is shared round-robin so every
matched collection gets its IOC searched before any collection gets a second value.

Verdicts are **defined by the SDK**, not the API. Each item carries the facts and a reason.

| Verdict | Rule |
|---|---|
| ACT_NOW | Tenant IOC matches, values were searched, no case found |
| INVESTIGATE | Tenant IOC matches and a case exists (cases listing the IOC as an entity come first; entity-only cases are named as such), or the case status could not be checked |
| GAP | Targets the profile, no matches, zero covering rules, no lookup errors |
| COVERED | Covering curated rules exist, no matches |
| MONITOR | Everything else |

"Case status unknown" happens when the API returns IOC matches but no affected-entity detail
(17 of 42 matched collections on gus-sdl on 2027-01-01; `fetchEntityMetadata` takes no time
window), when the case search budget runs out, or when every search fails. These items are
INVESTIGATE, never ACT_NOW. Suggested next steps may name `ti.threat_hunt.run`, the
campaign hunt capability.
