---
id: concept.entity_identity_resolution
title: Entity Identity Resolution (grouping SOAR entities into identities)
type: concept
applies_to:
- secops_siem
- secops_soar
related_features:
- feature.soar.case_management
tags:
- entities
- identity
- aliasing
- entity-context-graph
- scoping
status: stable
description: How to turn a case's SOAR involved entities into real-world identities before
  pivoting, using the Entity Context Graph's merged records and SecOps' alias priorities.
generated:
  by: jetski/agent
  at: '2027-01-01T14:10:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: entity-merging-in-google-secops
  resource: https://docs.google.com/document/d/1oajLcxdA8I5tegBzBshVYSpfeMcsvpB63LYgfB8RaJw
  title: Entity Merging in Google SecOps (cmmartin; enrichment, aliasing and ECG merge scenarios)
- id: secops-data-enrichment
  resource: https://docs.cloud.google.com/chronicle/docs/event-processing/data-enrichment
  title: Google SecOps data enrichment (user and asset aliasing priorities)
- id: secops-entity-graph
  resource: https://docs.cloud.google.com/chronicle/docs/event-processing/entity-graph
  title: Google SecOps Entity Context Graph (merging, validity intervals)
---

# Entity Identity Resolution

## 1. Why
SOAR involved entities are per-alert ontology mappings, not identities. On case 28818
(gus-sdl) one person appeared as four entities: `Dani H.` (display name), `dani.h`
(userid), `DANI.H@CYMBALGROUP.COM` (email) and `6313659329` (phone), and one host as a
hostname plus an IP. Pivoting on each entity separately is slow, duplicates work, and
misses activity recorded under aliases the case never listed.

## 2. What SecOps already does
- The **Entity Context Graph (ECG)** merges user and asset records from different context
  sources (different log types) that share an identifier into one golden record, readable
  at query time. One lookup for `dani.h` returned both emails (including
  `dani.h@corp.cymbalgroup.com`, which no string rule would find), the Windows SID,
  employee ID, product object IDs, both display names and the phone number.
- **User alias priority** (canonical identity): Windows SID > email > username > employee
  ID > product object ID. Lookup priority differs (email > SID > userid > employee ID).
- **Assets** merge cumulatively on hostname, `asset_id` and MAC; **IP is only a fallback**
  when `asset_id` is missing, because IPs are recycled.
- **Files, URLs, domains** merge only on exact identifiers (an MD5 and a SHA256 of the same
  file do not merge).

## 3. Three traps
1. **Merged is not searchable.** Ingestion-time enrichment writes only what the event's
   own lookup key reaches; a search on one alias misses events enriched through another.
   Scope on every alias, with case variants (UDM equality is case-sensitive: the same host
   had 550 events as `CYM-HQ-ADM-003` and 592 as `cym-hq-adm-003`).
2. **Validity windows.** Entity context is valid for about +/-5 days unless bounded, and
   entity search is filtered by validity interval. Resolve over the incident window plus a
   margin; an empty lookup in a narrow window is not evidence of no context.
3. **Namespaces and local accounts.** Namespaces isolate assets (an IP's identity is
   namespace + IP) but users resolve globally, so shared local account names (`root`,
   `Administrator`, `svc`, ...) collide across hosts and never identify one person.

## 4. Resolution order (implemented by `entity.identities.resolve`)
1. **Classify** each entity; skip with a reason: noisy values, shared local accounts,
   CVE / generic / threat signature / process entities, reference links such as
   attack.mitre.org URLs.
2. **Seed groups** with exact and structural rules: case-insensitive equality; host short
   name = FQDN first label; cloud resource path without the `//service.googleapis.com/`
   prefix; `projects/*/serviceAccounts/<email|numeric id>` as a user email or product
   object ID; a bare resource name joins the one path whose last segment equals it.
3. **Ask the ECG** (coverage first): users get `summarizeEntity` per userid/email **and**
   an entity graph search; hosts get an entity graph search. Merge groups sharing any
   returned alias. An IP joins a host only when that host's ECG record lists it.
4. **Fallback** (no ECG record): email local part = userid, marked `heuristic`.
5. **Canonical key** by SecOps alias priority (users: SID > email > userid > employee ID >
   product object ID; assets: `asset_id` > hostname > MAC).
6. **Scope** with `scope_forms(group)`: every alias and case variant, in the fields where it
   appears. `incident.scope` does this for a whole case: user->hosts, host->users and
   IP->hosts aggregates with first/last seen, plus counterparts not yet in the case.

## 5. Cost and quota
Graph searches long-poll the UDM search API (8-17 s each), so at most 2 run at once;
`summarizeEntity` (0.5-2 s) runs 3 at once; at most 20 groups are looked up and the rest are
reported as `over_limit`; the transport retries HTTP 429 with backoff. Measured on gus-sdl:
case 28818 resolved in 27 s with 5 lookups; case 28816 (44 entities) in 28 s with 7 lookups,
collapsing to 33 groups.

## 6. Known limits
- Only verified on gus-sdl. Tenants without identity context feeds get `heuristic` or
  `exact` groups only.
- The ECG reports what context sources say; a wrong HR or IdP record produces a wrong merge.
- `summarizeEntity` does not return merged aliases for hosts (only the queried hostname), so
  hosts always need the graph search.
