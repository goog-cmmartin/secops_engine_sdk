---
id: concept.workforce_identity_federation
title: SecOps identity (Google, workforce and workload federation) and role governance
type: concept
applies_to:
- gcp
- secops_siem
- secops_soar
related_features:
- feature.gcp.workforce_identity
- feature.siem.data_rbac
tags:
- iam
- federation
- access_governance
status: stable
description: How users from an external identity provider reach Google SecOps through
  Workforce Identity Federation, how IAM roles and Data RBAC scopes decide what they can
  do and see, and what the SDK can and cannot inspect.
generated:
  by: jetski/agent
  at: '2027-01-02T06:28:35Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: iam-workforce-identity-federation
  resource: https://cloud.google.com/iam/docs/workforce-identity-federation
  title: Workforce Identity Federation (Google Cloud IAM documentation)
- id: google-secops-configure-authentication
  resource: https://cloud.google.com/chronicle/docs/onboard/configure-authentication
  title: Configure third-party identity (Google SecOps documentation)
- id: google-secops-feature-access
  resource: https://cloud.google.com/chronicle/docs/secops/configure-feature-access
  title: Configure feature access control using IAM (Google SecOps documentation)
- id: google-secops-datarbac-overview
  resource: https://cloud.google.com/chronicle/docs/administration/datarbac-overview
  title: Data RBAC overview (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (identity.*, data_rbac.*, identity.caller)
---

# SecOps identity (Google, workforce and workload federation) and role governance

## 1. Model
Three identity types can reach Google SecOps:

| Identity | Who | How it appears in IAM |
|---|---|---|
| **Google identity** (Cloud Identity or Google Workspace accounts and groups) | People with Google accounts | `user:`, `group:` members |
| **Workforce Identity Federation** | People signing in through an external IdP (Okta, Entra ID, Ping) with SAML or OIDC; Google Cloud exchanges the assertion for short-lived credentials, and no accounts are synced | `principal://` or `principalSet://iam.googleapis.com/locations/global/workforcePools/<pool>/...` |
| **Workload Identity Federation** | Workloads outside Google Cloud (CI pipelines, other clouds) exchanging their own tokens for short-lived credentials, usually by impersonating a service account, without service account keys | `serviceAccount:` (impersonated), or workload pool `principal://` members |

A tenant can mix them. On gus-sdl on 2027-01-02, the admin roles were held by Google identities
(8 users, 1 group, 4 service accounts; the SDK's caller is a Google account) while
`roles/chronicle.viewer` was held by 21 workforce pool principals.

The SDK authenticates with Application Default Credentials, which work with all three.
`identity.caller` needs a verified email on the token (Google tokeninfo): Google accounts and
service accounts have one; whether a federated or workload token carries one is not verified.

Three layers decide access:
1. **Authentication**: a Google identity, or a workforce or workload pool and provider in the Google
   Cloud organisation.
2. **Feature access**: IAM role bindings on the SecOps project. Federated users and groups appear
   as the member types in the table above.
3. **Data access (Data RBAC)**: which events and entities a user sees, set by data access scopes
   (see `feature.siem.data_rbac`).

## 2. Roles that matter for audits
Predefined SecOps roles are prefixed `roles/chronicle.`. The ones to watch:
- `roles/chronicle.admin`: full SIEM administration (rules, feeds, parsers, settings).
- `roles/chronicle.soarAdmin`: full SOAR administration (environments, playbooks, integrations).
- `roles/chronicle.editor` and `roles/chronicle.viewer`: write and read access to SIEM features.
- `roles/chronicle.globalDataAccess`: sees all data regardless of Data RBAC scopes.
- `roles/chronicle.restrictedDataAccess` (and `...Viewer`): grants data access only through the
  scopes named in an IAM condition on the binding.
- `roles/chronicle.federationAdmin`: manages SecOps **federation** (data access across several
  SecOps instances). It has nothing to do with workforce pools or IdP group mappings.

Custom roles with `chronicle.*` permissions are common (18 on gus-sdl on 2027-01-02). Treat them
as privileged until their permission list shows otherwise.

## 3. Session and revocation behaviour
- Workforce pool session duration is configurable from 15 minutes to 12 hours (default 1 hour).
- Removing a user from an IdP group does not end an existing session. The change applies when the
  session expires and the user signs in again. For urgent revocation, also disable the user in
  the IdP and remove any direct IAM bindings.

## 4. What the SDK can see
- `identity.iam.bindings` reads the project IAM policy and classifies members as user, group,
  service account, workforce pool principal or domain.
- `identity.custom_roles.list` lists project custom roles with `chronicle.*` permissions.
- `data_rbac.*` reads scopes, labels and SOAR environment scope bindings.
- `identity.caller` maps the caller's email to its SOAR user (GUID, SOC roles, environment access).

The SDK cannot read workforce pool or provider configuration (attribute mappings, session
duration, provider state) or IdP group membership. Those need the IAM workforce pools API or the
IdP's own audit, outside the SDK.
