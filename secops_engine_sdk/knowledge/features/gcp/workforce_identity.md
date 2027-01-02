---
id: feature.gcp.workforce_identity
title: SecOps IAM bindings and workforce identity principals
type: feature
platform: gcp
sdk_capabilities:
- identity.iam.bindings
- identity.custom_roles.list
- identity.inventory.report
- identity.caller
- data_rbac.scope.search
mcp_tools:
- get_chronicle_iam_bindings
- get_chronicle_custom_roles
- fetch_inventory_identity_report
- get_caller_identity
- search_data_access_scopes
related_concepts:
- concept.workforce_identity_federation
status: stable
description: Read-only view of who holds SecOps access on the Google Cloud project (users,
  groups, service accounts and workforce pool principals), which custom roles carry
  chronicle.* permissions, and how the caller maps to a SOAR user.
generated:
  by: jetski/agent
  at: '2027-01-02T06:28:35Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-feature-access
  resource: https://cloud.google.com/chronicle/docs/secops/configure-feature-access
  title: Configure feature access control using IAM (Google SecOps documentation)
- id: iam-workforce-identity-federation
  resource: https://cloud.google.com/iam/docs/workforce-identity-federation
  title: Workforce Identity Federation (Google Cloud IAM documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (identity.*, data_rbac.scope.search)
---

# SecOps IAM bindings and workforce identity principals

## 1. Purpose
Answer "who can do what in this SecOps tenant" from the project IAM policy. Background is in
`concept.workforce_identity_federation`.

## 2. SDK capabilities

| Capability | Facade method | What it returns |
|---|---|---|
| `identity.iam.bindings` | `get_chronicle_iam_bindings(project_id=None)` | Chronicle-related role bindings from `cloudresourcemanager.googleapis.com/v1/projects/<p>:getIamPolicy`: role, title, custom flag, members, IAM condition |
| `identity.custom_roles.list` | `get_chronicle_custom_roles(project_id=None)` | Project custom roles (`iam.googleapis.com/v1/projects/<p>/roles?view=FULL`) that include `chronicle.*` permissions, with those permissions listed |
| `identity.inventory.report` | `fetch_inventory_identity_report(tenant_id=None)` | "SecOps Access" audit from an external SecOps Inventory service. Not a Google API, see limits |
| `identity.caller` | `get_caller_identity(soar_user=None)` | The caller (or a given email or GUID) as a SOAR user: GUID, SOC roles, environment access |
| `data_rbac.scope.search` | `search_data_access_scopes(query, limit)` | Data access scopes and whether the caller has global data access |

`generate_identity_governance_report(project_id=None)` is a facade helper (no capability ID) that
runs the first three and counts users, groups, service accounts and workforce pool principals.

## 3. Behaviour and limits
- Only the **project** IAM policy is read. Bindings inherited from the folder or organisation are
  not returned.
- `identity.iam.bindings` keeps predefined `roles/chronicle.*` roles and project custom roles
  whose full role name (project ID plus role ID) contains "chronicle" or "secops". A custom role with `chronicle.*` permissions but
  another name is missed: cross-check with `identity.custom_roles.list`.
- Members are classified by prefix: `user:`, `group:`, `serviceAccount:`, `domain:`, and
  `principal://` or `principalSet://` as workforce pool principals.
- `identity.custom_roles.list` reads one page of the roles list and does not follow
  `nextPageToken`. Unverified whether projects with very many custom roles are truncated.
- `identity.inventory.report` calls `SECOPS_INVENTORY_BASE_URL` (default `http://localhost:8000`).
  If no such service runs it returns `status: UNAVAILABLE` with the error, rather than failing.
- The SDK cannot read workforce pool or provider configuration, or IdP group membership.

## 4. On gus-sdl (2027-01-02)
- `identity.iam.bindings` returned 23 bindings: 5 predefined roles and 18 custom roles.
  `roles/chronicle.admin` and `roles/chronicle.soarAdmin` were each held by 8 users, 1 group and
  4 service accounts. `roles/chronicle.viewer` had 21 workforce pool principals.
- `identity.custom_roles.list` returned 18 custom roles with `chronicle.*` permissions.
- `identity.inventory.report` returned `UNAVAILABLE` (connection refused): no Inventory service
  is configured for this SDK install.
