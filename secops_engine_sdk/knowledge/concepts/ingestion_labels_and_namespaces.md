---
id: concept.ingestion_labels_and_namespaces
title: Ingestion labels, asset namespaces and Data RBAC hygiene
type: concept
applies_to:
- secops_siem
related_features:
- feature.siem.data_rbac
- feature.siem.feed_management
- feature.siem.parser_lifecycle
tags:
- ingestion
- namespaces
- labels
- rbac
- data-hygiene
- rfc1918
status: stable
description: What ingestion labels and asset namespaces are, why Data RBAC depends on them,
  how the SDK audits them, and the hygiene findings it raises.
generated:
  by: jetski/agent
  at: '2027-01-02T06:45:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-asset-namespaces
  resource: https://cloud.google.com/chronicle/docs/investigation/asset-namespaces
  title: Manage asset namespaces (Google SecOps documentation)
- id: google-secops-datarbac
  resource: https://cloud.google.com/chronicle/docs/administration/datarbac-overview
  title: Data RBAC overview (Google SecOps documentation)
- id: google-secops-udm-overview
  resource: https://cloud.google.com/chronicle/docs/unified-data-model/udm-overview
  title: Unified Data Model overview (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (ingestion.labels.analyze, ingestion.namespaces.analyze, ingestion.rbac_alignment.audit,
    ingestion.labels_and_namespaces.analyze)
---

# Ingestion labels, asset namespaces and Data RBAC hygiene

## 1. Mental model
Two tags are set at ingestion time and stored on every UDM event:
- **Ingestion labels** (`metadata.ingestion_labels`): free-form key-value pairs. There is no
  central schema, so consistency is the operator's job. Feeds, Bindplane collectors,
  forwarders and `log.import` can all set them.
- **Asset namespaces** (`metadata.base_labels.namespaces`): optional. They separate assets that
  share an address space, for example two sites that both use `10.0.1.0/24` (RFC 1918). Data
  without a namespace goes into the default `untagged` namespace.

Data RBAC data access labels and scopes are UDM filters, often over these two fields. If a
feed drops a label or sets the wrong namespace, events fall outside the intended scope (users
lose access) or inside the wrong one (data leaks across teams).

## 2. SDK capabilities
They run GoogleSQL over the `events` table through `dashboard.execute_query`
(`dialect="SQL"`). The analyze capabilities take `lookback_days` (default 7);
`ingestion.rbac_alignment.audit` takes optional `active_label_keys` and `active_namespaces`
sets and otherwise queries them with the default 7-day window.

| Capability | Returns |
|---|---|
| `ingestion.labels.analyze` | Each label key with its log types and event count; `is_auto_generated` is True for keys starting `gcp_`, `aws_`, `azure_` or `google_` (a name heuristic, not a platform flag) |
| `ingestion.namespaces.analyze` | Each namespace with log types and event count; flags network log types prone to RFC 1918 collisions |
| `ingestion.rbac_alignment.audit` | Each Data Access Label, the label keys and namespaces its UDM query references, and whether live telemetry carries them; labels that filter on other fields are reported ACTIVE_MATCH without a check |
| `ingestion.labels_and_namespaces.analyze` | All of the above plus untagged and unlabelled volume for the top 25 log types, and hygiene findings (section 4) |

On gus-sdl on 2027-01-02 (1-day lookback): namespaces in use were S1, CRWD, MDE, Demoverse and
four `cymbal-*` namespaces; label keys included `source`, `config`, `sourceUsecase` and
`ingestion_source`; no key matched the auto-generated prefixes, GCP_CLOUDAUDIT carried no
ingestion labels, and the tenant had no Data Access Labels.

## 3. Audit queries
These are the queries the SDK runs (`engine/workflows/namespace_labels.py`). They can be run
directly with `dashboard.execute_query(query_text=..., dialect="SQL")` for a custom window.

Active ingestion label keys:
```sql
SELECT
  label.key AS ingestion_label_key,
  ARRAY_AGG(DISTINCT metadata.log_type) AS log_types,
  COUNT(1) AS event_count
FROM events,
UNNEST(metadata.ingestion_labels) AS label
WHERE
  NULLIF(label.key, '') IS NOT NULL
GROUP BY 1
ORDER BY event_count DESC
```

Active namespaces:
```sql
SELECT
  namespace,
  ARRAY_AGG(DISTINCT metadata.log_type) AS log_types,
  COUNT(1) AS event_count
FROM events,
UNNEST(metadata.base_labels.namespaces) AS namespace
WHERE
  NULLIF(namespace, '') IS NOT NULL
GROUP BY 1
ORDER BY event_count DESC
```

Untagged (no namespace) and unlabelled volume per log type:
```sql
SELECT
  metadata.log_type,
  COUNT(1) AS event_count
FROM events
WHERE ARRAY_LENGTH(metadata.base_labels.namespaces) = 0 OR metadata.base_labels.namespaces IS NULL
GROUP BY 1
ORDER BY event_count DESC
```
For unlabelled volume, replace the `WHERE` clause with
`ARRAY_LENGTH(metadata.ingestion_labels) = 0 OR metadata.ingestion_labels IS NULL`.

## 4. Hygiene findings
`ingestion.labels_and_namespaces.analyze` raises these findings:

| Finding | Severity | Trigger | Fix |
|---|---|---|---|
| `DATA_RBAC_GAP` | HIGH | A Data Access Label references a label key or namespace not seen in telemetry, so it never matches | Fix the feed or collector tagging, or correct the label's UDM query |
| `RFC1918_OVERLAP_RISK` | HIGH | More than 10,000 events of a listed network log type (for example PAN_FIREWALL, GCP_VPC_FLOW, ZSCALER_WEBPROXY, INFOBLOX_DHCP) sit in the untagged namespace | Set a namespace per site, VPC or collector group at ingestion |
| `MISSING_INGESTION_LABELS` | MEDIUM | Audit log types (GCP_CLOUDAUDIT, WORKSPACE_ACTIVITY, OKTA, AZURE_AD, CHRONICLE_SOAR_AUDIT, AWS_CLOUDTRAIL) have unlabelled events | Add consistent labels if Data RBAC needs to partition these logs |
| `INCONSISTENT_TAGGING` | LOW | Two keys differ only by case or `-`/`_` (for example `source` and `Source`) | Pick one key and normalize collectors and feeds |

On gus-sdl on 2027-01-02 the analysis raised `MISSING_INGESTION_LABELS` and
`INCONSISTENT_TAGGING` for `source` / `Source` (the latter on SALESFORCE).

Notes:
- The RFC 1918 finding is a risk signal, not proof of a collision: it fires on volume alone,
  whether or not sites actually reuse address ranges.
- Untagged data is expected when a tenant has one address space. Namespaces are only needed
  where ranges overlap.

## 5. Practice
- Before creating or changing a Data Access Label, run `ingestion.rbac_alignment.audit` to
  confirm every referenced label key and namespace exists in telemetry.
- When onboarding a feed (`feed.create`, `feed.update` can set namespace and labels) or a
  Bindplane pipeline, set a namespace for any source with private addresses that may overlap,
  and use one key convention (for example lowercase snake_case). Feed writes need human
  approval; only `feed.delete` and `feed.generate_secret` also require a confirm flag.
- Forwarders are deprecated; do not plan label or namespace changes on them. Move the source
  to Bindplane or a feed.
