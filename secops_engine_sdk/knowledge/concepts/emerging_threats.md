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
  at: '2027-01-01T17:40:00Z'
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
