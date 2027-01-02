---
id: feature.siem.siem_settings
title: SIEM tenant settings, Gemini agent settings and processing pipelines
type: feature
platform: secops_siem
sdk_capabilities:
- siem.tenant.get
- siem.agent_settings.get
- siem.risk_config.get
- siem.managed_domains.get
- pipeline.search
- pipeline.get
- tenant.posture.audit
mcp_tools:
- get_tenant_instance
- get_agent_settings
- get_entity_risk_config
- get_managed_domain_settings
- search_log_processing_pipelines
- get_log_processing_pipeline
- audit_tenant_posture
status: stable
description: Read the SecOps instance record and feature flags, Gemini triage agent
  settings, UEBA risk scoring defaults, managed email domains and log processing pipelines,
  individually or as one posture snapshot.
generated:
  by: jetski/agent
  at: '2027-01-02T06:28:35Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-docs
  resource: https://cloud.google.com/chronicle/docs
  title: Google SecOps documentation
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (siem_settings category)
---

# SIEM tenant settings, Gemini agent settings and processing pipelines

## 1. Purpose
Read tenant-wide SIEM configuration for audits and drift checks. All capabilities here are
read-only; the SDK has no write capabilities for these settings.

## 2. SDK capabilities

| Capability | Facade method | Returns |
|---|---|---|
| `siem.tenant.get` | `get_tenant_instance()` | Instance state, display name, customer code, SecOps URLs, frontend paths and the flags `secops_ui_enabled`, `data_rbac_enabled`, `triage_agent_enabled` |
| `siem.agent_settings.get` | `get_agent_settings()` | Gemini triage agent: `auto_investigation_enabled`, `alert_filter`, `auto_investigation_delay`, auto and manual investigation quota limits |
| `siem.risk_config.get` | `get_entity_risk_config()` | UEBA defaults: detection and alert risk scores, weighting factor, closed-alert coefficient |
| `siem.managed_domains.get` | `get_managed_domain_settings()` | Managed email domains (domain, added time, added by) |
| `pipeline.search` | `search_log_processing_pipelines(query=None, log_type=None, limit=50)` | Log processing pipelines with stream log types, processor count and BindPlane URL (from `customMetadata` key `bindplaneURL`) |
| `pipeline.get` | `get_log_processing_pipeline(identifier_or_title)` | One pipeline with its processors. Accepts an ID, a full resource name or a display name |
| `tenant.posture.audit` | `audit_tenant_posture()` | One report combining the above with Data RBAC scopes and labels, SOAR global settings and SOC topography (see `task.platform_engineer.audit_tenant_configuration_posture`) |

Notes:
- `siem.tenant.get`'s catalogue description mentions workforce pool providers. The instance
  record does not contain them: on gus-sdl the response keys were `complianceRequirements`,
  `createTime`, `customerCode`, `deleteTime`, `displayName`, `frontendPathConfigs`,
  `instanceConfig`, `name`, `purgeTime`, `secopsUrls`, `state`.
- `pipeline.search` reads one page of up to 1,000 pipelines and filters client-side (`query` on
  name, description and ID; `log_type` on stream log types).

## 3. On gus-sdl (2027-01-02)
- Instance `ACTIVE`; SecOps UI, Data RBAC and triage agent flags all `true`.
- Gemini agent: auto investigation on, delay `300s`, quotas 100 auto and 100 manual. The alert
  filter selects alerts by `udm.metadata.event_type` (43 event types, OR-ed).
- UEBA risk defaults: detection score 15, alert score 40, weighting factor 0.2, closed-alert
  coefficient 1.0.
- 0 managed email domains; 1 log processing pipeline (`crowdstrike`).
