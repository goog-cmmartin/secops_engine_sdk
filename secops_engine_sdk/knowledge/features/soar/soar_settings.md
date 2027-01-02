---
id: feature.soar.soar_settings
title: SOAR settings (users, roles, environments, connectors, SLAs)
type: feature
platform: secops_soar
sdk_capabilities:
- identity.caller
- soar.user.search
- soar.user.get
- soar.soc_role.list
- soar.environment.search
- soar.environment.get
- soar.environment_group.search
- soar.company.get
- soar.data_retention.get
- soar.email_settings.get
- soar.support_settings.get
- soar.remote_agent.search
- soar.remote_agent.get
- soar.network.search
- soar.network.get
- soar.domain.search
- soar.domain.get
- soar.custom_list.search
- soar.custom_list.get
- soar.email_template.search
- soar.email_template.get
- soar.entities_blocklist.search
- soar.entities_blocklist.get
- soar.sla_definition.search
- soar.sla_definition.get
- soar.request_template.search
- soar.request_template.get
- soar.ingestion_connector.search
- soar.ingestion_connector.get
- soar.webhook.search
- soar.webhook.get
mcp_tools:
- get_caller_identity
- search_soar_users
- get_soar_user
- list_soc_roles
- search_environments
- get_environment
- search_environment_groups
- get_company_settings
- get_data_retention_settings
- get_email_settings
- get_support_settings
- search_remote_agents
- get_remote_agent
- search_soar_networks
- get_soar_network
- search_soar_domains
- get_soar_domain
- search_soar_custom_lists
- get_soar_custom_list
- search_email_templates
- get_email_template
- search_entities_blocklists
- get_entities_blocklist
- search_sla_definitions
- get_sla_definition
- search_request_templates
- get_request_template
- search_soar_ingestion_connectors
- get_soar_ingestion_connector
- search_soar_webhooks
- get_soar_webhook
related_concepts:
- concept.soar_case_lifecycle
- concept.soc_metrics
status: stable
description: Read-only view of SOAR tenant settings - caller identity, users, SOC roles,
  environments, networks and domains, lists, SLAs, ingestion connectors and webhooks.
generated:
  by: jetski/agent
  at: '2027-01-02T06:45:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-cases-overview
  resource: https://cloud.google.com/chronicle/docs/soar/investigate/working-with-cases/cases-overview
  title: Cases overview (Google SecOps documentation)
- id: google-secops-configure-integrations
  resource: https://cloud.google.com/chronicle/docs/soar/respond/integrations-setup/configure-integrations
  title: Configure integrations (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (soar_settings domain, 31 queries)
---

# SOAR settings

## 1. Purpose and scope
The `soar_settings` domain has 31 read-only queries and no writes. Agents use it to resolve
who they act as, which roles and environments exist, and how alerts enter SOAR. Changes go
through the SecOps UI.

## 2. Identity, users and roles
- `identity.caller`: resolves the verified Application Default Credentials email (or a given
  email or GUID) to its SOAR user: the GUID that case assignment and threat hunts expect,
  full name, SOC roles and environment access. Cached per engine. Use it for "my cases" and
  "assign to me".
- `soar.user.search` / `.get`: users with roles, permission groups and environment access.
- `soar.soc_role.list`: SOC roles and which other roles each can access. Role names are the
  `@Role` values `case.assign` accepts.

On gus-sdl on 2027-01-02, the caller resolved with `source=adc` to a SOAR user with SOC role 1
and all environments. The SOC roles were Incident Response, Automation Triage, CISO,
SocManager, Tier3, Tier2, Tier1 and Administrator.

## 3. Environments and tenant scope
- `soar.environment.search` / `.get`: environments (aliases, retention, weight).
  `soar.environment_group.search`: environment groups.
- `soar.network.*` and `soar.domain.*`: internal CIDR ranges and approved domains per
  environment, used to tell internal from external entities.
- `soar.data_retention.get`, `soar.company.get`, `soar.support_settings.get`,
  `soar.email_settings.get`: tenant-wide settings.

On gus-sdl on 2027-01-02: 11 environments (including Cymbal Bank, Cymbal Group HQ, LogStory,
Demoverse and Default Environment), no environment groups, one network ("Cymbal Network").
Domains, company, support and email settings were not checked live.

## 4. Case inputs and automation support
- `soar.ingestion_connector.search` / `.get`: connector instances that create SOAR alerts
  (integration, environment, enabled, interval). gus-sdl had one on 2027-01-02: "Google
  Chronicle - Chronicle Alerts Connector 1" in Default Environment, enabled, every 10 s.
- `soar.webhook.search` / `.get`: event ingestion webhooks. gus-sdl had one ("Demoverse
  AdHoc Webhook").
- `soar.sla_definition.search` / `.get`: SLA rules by stage and priority. gus-sdl had none on
  2027-01-02, so SLA-based prioritisation can't be verified there; `soc.metrics` reports
  whether SLA definitions exist.
- `soar.custom_list.*`, `soar.entities_blocklist.*`, `soar.email_template.*`,
  `soar.request_template.*`: lists used by playbooks, entity extraction exclusions, email
  templates and manual case request forms. gus-sdl had one custom list and no blocklist
  entries; templates were not checked.
- `soar.remote_agent.search` / `.get`: remote agents. gus-sdl had none. `.get` returns
  certificates and installer links: don't copy them into comments or documents.

## 5. Constraints
- All `.search` capabilities are unbounded and need a filter when called through an agent
  toolset (docs/CAPABILITIES.md cardinality legend).
- Settings reads can include contact details and mail server configuration. Quote only what
  the task needs.
