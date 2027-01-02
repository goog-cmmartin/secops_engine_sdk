---
id: task.platform_engineer.audit_identity_access
title: Audit SecOps IAM access and Data RBAC assignments
type: task
persona: persona.platform_engineer
trigger:
- scheduled_weekly
- on_demand
capabilities_used:
- identity.iam.bindings
- identity.custom_roles.list
- identity.caller
- siem.tenant.get
- data_rbac.scope.search
- data_rbac.scope.get
- data_rbac.environment.search
related_concepts:
- concept.workforce_identity_federation
related_features:
- feature.gcp.workforce_identity
- feature.siem.data_rbac
evaluation_rules:
  admin_roles:
  - roles/chronicle.admin
  - roles/chronicle.soarAdmin
  flag_direct_user_admin_bindings: true
  flag_unreferenced_data_access_scopes: true
status: stable
description: Review who holds SecOps admin and data access on the project - predefined and
  custom roles, workforce pool principals, Data RBAC scopes and SOAR environment bindings -
  and report findings for the identity team. Read-only.
generated:
  by: jetski/agent
  at: '2027-01-02T06:28:35Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-feature-access
  resource: https://cloud.google.com/chronicle/docs/secops/configure-feature-access
  title: Configure feature access control using IAM (Google SecOps documentation)
- id: google-secops-datarbac-configure
  resource: https://cloud.google.com/chronicle/docs/administration/configure-datarbac-users
  title: Configure Data RBAC for users (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (identity.*, data_rbac.*, siem.tenant.get)
---

# Audit SecOps IAM access and Data RBAC assignments

## 1. Intent
Find privileged or unscoped access that nobody intended: admin roles held outside the governed
groups, custom roles with write permissions, and data access that Data RBAC does not restrict.
The output is a findings list for the identity team. The SDK changes nothing.

## 2. Preconditions
- The caller can read the project IAM policy and roles (for example `roles/iam.securityReviewer`
  or `roles/viewer` on the SecOps project) and has SecOps read access.
- Background on roles and workforce principals: `concept.workforce_identity_federation`.

## 3. Procedure

### Step 1: Pull Chronicle role bindings
Call `identity.iam.bindings`. For each binding, count members by type (user, group, service
account, workforce pool principal, domain, other) and note any IAM condition.
- Admin roles (`roles/chronicle.admin`, `roles/chronicle.soarAdmin`): list every member. Direct
  `user:` members bypass group-based governance; report them for review. On a tenant that signs
  in through workforce federation, a `user:` member is a Google account outside the IdP.
- `domain:` members and unconditioned `roles/chronicle.globalDataAccess` bindings grant broad
  access; report them.

### Step 2: Review custom roles
Call `identity.custom_roles.list`. For each role, separate read permissions (`get`, `list`) from
write permissions. Check every role with `chronicle.*` permissions against Step 1:
`identity.iam.bindings` only keeps custom roles whose full role name (project ID plus role ID) contains "chronicle" or
"secops", so a
differently named role can be bound without showing up there.

### Step 3: Check data access
- `siem.tenant.get`: is `data_rbac_enabled` true?
- `data_rbac.scope.search`: list scopes; `data_rbac.scope.get` for allowed and denied labels.
- Match scopes to IAM conditions on `roles/chronicle.restrictedDataAccess` bindings from Step 1.
  A scope that no condition names is unused; a condition naming a missing scope grants nothing.
- `data_rbac.environment.search`: list SOAR environments and the scopes bound to each.

### Step 4: Check specific people on the SOAR side
For a named user, `identity.caller` with their email or GUID returns their SOAR SOC roles and
whether they have access to all environments.

### Step 5: Report
Group findings as:
- **Review**: direct user admin bindings, unused scopes, custom roles with write permissions.
- **Urgent**: an admin binding for a principal the customer does not recognise, a `domain:` or
  `allUsers`-style member on a Chronicle role, or unconditioned global data access where Data
  RBAC is meant to segment data.

## 4. Escalation and limits
- The SDK cannot change IAM. Hand findings to the identity or cloud team; they remove bindings.
- Not visible to the SDK: bindings inherited from folder or organisation, workforce pool and
  provider configuration, and IdP group membership. State these as not checked.
- `identity.inventory.report` needs an external SecOps Inventory service; skip it unless one is
  configured.
- On gus-sdl on 2027-01-02: `roles/chronicle.admin` and `roles/chronicle.soarAdmin` each had 8
  direct users, 1 group and 4 service accounts; `roles/chronicle.viewer` had 21 workforce pool
  principals; 18 custom roles carried `chronicle.*` permissions. Data RBAC was enabled with 0
  scopes, and none of the 11 SOAR environments was bound to a scope.
