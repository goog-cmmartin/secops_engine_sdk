---
id: feature.soar.integrations
title: SOAR integrations, marketplace, actions and jobs
type: feature
platform: secops_soar
sdk_capabilities:
- integration.search
- integration.get
- integration.instances
- integration.actions.list
- integration.remote_agents
- integration.instance.affected_items
- integration.instance.create
- integration.instance.update
- integration.instance.delete
- marketplace_integration.search
- marketplace_integration.get
- marketplace_integration.diff
- marketplace_integration.affected_items
- marketplace_integration.install
- job.search
- job.get
- job.instances
- job.logs
- job.update
- job.instance.create
- job.instance.update
- alert.enrichment_actions.list
- alert.enrich
mcp_tools:
- search_integrations
- get_integration
- list_integration_instances
- list_integration_actions
- list_remote_agents
- get_integration_instance_affected_items
- create_integration_instance
- update_integration_instance
- delete_integration_instance
- search_marketplace_integrations
- get_marketplace_integration
- get_marketplace_integration_diff
- get_marketplace_integration_affected_items
- install_marketplace_integration
- search_jobs
- get_job
- list_job_instances
- get_job_instance_logs
- update_job
- create_job_instance
- update_job_instance
- fetch_enrichment_actions
- execute_actions
related_concepts:
- concept.soar_case_lifecycle
status: stable
description: Reading installed SOAR integrations, their instances, actions and scheduled
  jobs, checking Content Hub updates, running enrichment actions, and the integration writes
  that need human approval.
generated:
  by: jetski/agent
  at: '2027-01-02T06:45:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-marketplace
  resource: https://cloud.google.com/chronicle/docs/soar/marketplace-integrations
  title: Marketplace integrations (Google SecOps documentation)
- id: google-secops-configure-integrations
  resource: https://cloud.google.com/chronicle/docs/soar/respond/integrations-setup/configure-integrations
  title: Configure integrations (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (integration, marketplace_integration, job, alert domains)
- id: sdk-mcp-parity
  resource: docs/MCP_PARITY.md
  title: MCP parity (enrichment, manual and remediation actions)
---

# SOAR integrations, marketplace, actions and jobs

## 1. Purpose and scope
Playbooks, enrichment and remediation run actions from installed integrations. An action can
only run where its integration has a configured instance for the case's environment (or a
global one). Use these capabilities to check what is installed, configured and runnable
before recommending or running an action.

## 2. Reads

| Capability | Returns | Notes |
|---|---|---|
| `integration.search` | Installed integrations (version, certified, custom, instance count) | Filters: `query`, `environment`, `is_configured`, `is_certified`; default `limit=100` |
| `integration.get` | One integration with instances and documentation | |
| `integration.instances` | Configured instances per integration or environment | |
| `integration.actions.list` | Actions of one integration (or all with `"-"`) | By default adds `configured_environments`, `has_configured_instance` and `runnable`; `runnable_only=True` with `environment=` keeps what can run there. Scripts and AI descriptions are off by default |
| `integration.remote_agents` | Remote agents and their environments | Same data as `soar.remote_agent.search` in `feature.soar.soar_settings` |
| `integration.instance.affected_items` | Playbooks that depend on an instance | Check before changing or deleting an instance |
| `marketplace_integration.search` / `.get` / `.diff` / `.affected_items` | Content Hub catalogue, install and update state, version differences, affected playbooks and instances | Filters include `installed`, `update_available`, `certified`; default `limit=50` |
| `job.search` / `.get` / `.instances` / `.logs` | Scheduled jobs per integration, their deployed instances and run logs | `job.search` defaults to `limit=100`, `job.logs` to `limit=20`; `job.get` and `job.instances` take no limit |
| `alert.enrichment_actions.list` | Enrichment actions available for a SIEM alert's environment, with parameters and entity types | |

On gus-sdl on 2027-01-02: 56 installed integrations (47 with a configured instance), 70
integration instances, no remote agents, 59 job definitions. The marketplace view showed 40
installed Content Hub integrations, 25 of them with an update available.

## 3. Running enrichment
`alert.enrich` runs enrichment actions on a SIEM alert's entities after checking each action
against the alert's enrichment catalogue, entity types and parameters. It is a write, listed
in the Tier 2 `agent_writes` only. The platform limits this path to enrichment actions.

Response actions (isolate host, disable user) do not run through this page's capabilities:
the SDK defers `execute_manual_action` and routes response through playbooks or Remediation
Agent plans with approval (see docs/MCP_PARITY.md and `feature.soar.case_management`).

## 4. Writes that need approval
No persona lists these in `agent_writes`:
- `integration.instance.create`: creates an instance in one environment with default
  parameter values (no credentials).
- `integration.instance.update`: reads the instance's parameters, merges the new values
  (keyed by display name) and writes them back.
- `integration.instance.delete`: refuses when playbooks depend on the instance unless
  `force=True`.
- `marketplace_integration.install`: installs a Content Hub integration without creating
  instances or storing credentials.
- `job.update`, `job.instance.create`, `job.instance.update`: change job definitions,
  schedules, parameters or enabled state.

Never put integration credentials in prompts, comments or knowledge documents.
