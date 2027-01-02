---
id: feature.siem.data_rbac
title: Data RBAC scopes, labels and environment bindings
type: feature
platform: secops_siem
sdk_capabilities:
- data_rbac.scope.search
- data_rbac.scope.get
- data_rbac.label.search
- data_rbac.label.get
- data_rbac.environment.search
mcp_tools:
- search_data_access_scopes
- get_data_access_scope
- search_data_access_labels
- get_data_access_label
- search_environment_scopes
related_concepts:
- concept.workforce_identity_federation
- concept.ingestion_labels_and_namespaces
status: stable
description: Read Data RBAC configuration - data access scopes, custom data access labels
  and the scopes bound to SOAR environments - to check who can see which data.
generated:
  by: jetski/agent
  at: '2027-01-02T06:28:35Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-datarbac-overview
  resource: https://cloud.google.com/chronicle/docs/administration/datarbac-overview
  title: Data RBAC overview (Google SecOps documentation)
- id: google-secops-datarbac-configure
  resource: https://cloud.google.com/chronicle/docs/administration/configure-datarbac-users
  title: Configure Data RBAC for users (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (data_rbac.*)
---

# Data RBAC scopes, labels and environment bindings

## 1. Model
Data RBAC limits which events and entities a user can see.
- **Labels** select data. Default labels come from ingestion (log type, namespace, ingestion
  labels); custom labels are defined by a UDM query.
- **Scopes** combine allowed and denied labels. A user gets a scope through an IAM binding of
  `roles/chronicle.restrictedDataAccess` with an IAM condition naming the scope.
- Users with `roles/chronicle.globalDataAccess` see all data regardless of scopes.

Data RBAC depends on consistent ingestion labels and namespaces; see
`concept.ingestion_labels_and_namespaces`.

## 2. SDK capabilities (all read-only)

| Capability | Facade method | Returns |
|---|---|---|
| `data_rbac.scope.search` | `search_data_access_scopes(query="", limit=100)` | Scopes with `allow_all`, allowed and denied label counts, author, last editor; plus `global_scope_granted` for the caller |
| `data_rbac.scope.get` | `get_data_access_scope(scope_id)` | One scope with its allowed and denied label lists |
| `data_rbac.label.search` | `search_data_access_labels(query="", limit=100)` | Custom labels with their UDM query |
| `data_rbac.label.get` | `get_data_access_label(label_id)` | One label with its UDM query |
| `data_rbac.environment.search` | `search_environment_scopes(query="", limit=100)` | SOAR environments with the scope names bound to each (parsed from `dataAccessScopesJson`) |

Behaviour:
- Each search reads one API page of up to 1,000 items, then filters client-side: `query` is a
  case-insensitive substring match on ID, display name, description and (for labels) the UDM
  query, (scopes) author and (environments) bound scope names. `total_count` is the count after filtering; `limit` truncates the returned list.
- The SDK has no Data RBAC write capabilities. It cannot read which principals hold a scope:
  that lives in IAM conditions, visible through `identity.iam.bindings` (the `condition` field).
- Whether Data RBAC is on for the instance is reported by `siem.tenant.get`
  (`data_rbac_enabled`).

## 3. On gus-sdl (2027-01-02)
- `siem.tenant.get` reported `data_rbac_enabled: true`.
- `data_rbac.scope.search` and `data_rbac.label.search` returned 0 scopes and 0 custom labels;
  the caller had global data access (`global_scope_granted: true`).
- `data_rbac.environment.search` returned 11 SOAR environments, none bound to a scope.

So on this tenant Data RBAC is enabled but not used to restrict anyone. Do not report "0 scopes"
as a misconfiguration without first checking whether the customer intends to segment data.
