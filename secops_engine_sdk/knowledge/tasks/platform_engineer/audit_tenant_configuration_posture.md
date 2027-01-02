---
id: task.platform_engineer.audit_tenant_configuration_posture
title: Audit tenant configuration posture and drift
type: task
persona: persona.platform_engineer
trigger:
- scheduled_daily
- on_demand
capabilities_used:
- tenant.posture.audit
- siem.tenant.get
- siem.agent_settings.get
- siem.risk_config.get
- siem.managed_domains.get
- pipeline.search
- data_rbac.scope.search
- soar.company.get
- soar.data_retention.get
- soar.support_settings.get
- case_config.alert_grouping.settings.get
related_concepts:
- concept.workforce_identity_federation
- concept.ingestion_pipeline_topology
related_features:
- feature.siem.siem_settings
- feature.siem.data_rbac
- feature.soar.soar_settings
evaluation_rules:
  critical_configuration_drift: 0
  unauthorized_support_access: false
status: stable
description: Snapshot the tenant's SIEM and SOAR configuration with tenant.posture.audit,
  compare it with the last approved baseline, and escalate security-relevant drift such as
  shorter data retention or Google support access being turned on.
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
  title: SDK capability catalogue (tenant.posture.audit and the reads it composes)
---

# Audit tenant configuration posture and drift

## 1. Intent
Detect configuration changes that weaken the tenant: shorter retention, support access turned on,
Data RBAC turned off, scopes removed, Gemini triage settings changed. Approved changes become the
new baseline.

## 2. Preconditions
- SecOps read access to SIEM settings and SOAR settings.
- Drift comparison needs a stored baseline. Baselines live in the Evidence Fabric store
  (`tenant_baselines`, Firestore or the local file store), which the Tenant Posture agent tools
  write. The engine capability itself keeps no history.

## 3. Procedure

### Step 1: Take a snapshot
Call `tenant.posture.audit` (`audit_tenant_posture()`). It makes about 19 read calls and returns
one dictionary:
- `instance`: state and the flags `secops_ui_enabled`, `data_rbac_enabled`, `triage_agent_enabled`;
- `gemini_ai`: auto investigation on or off, alert filter, delay, quotas;
- `ueba_risk`: risk scoring defaults;
- `governance`: managed domains, pipelines, Data RBAC scopes and labels (first 50 of each);
- `soar_settings`: company settings, data retention, custom email, support access, alert grouping,
  case title format;
- `topography`: SOC roles, environments, remote agents, networks, domains, custom lists (first 50 of each, SOC roles uncapped).

### Step 2: Compare with the baseline
The Tenant Posture agent tools do this: `audit_tenant_posture(snapshot=True, tag=<change ticket>)`
hashes each subsystem (SHA-256), loads the latest baseline, diffs it and saves the new snapshot;
`detect_configuration_drift(baseline_id=None)` diffs without saving. With no prior baseline the
status is `INITIAL_BASELINE`.

Severities the diff assigns (from the code):

| Severity | Changes |
|---|---|
| CRITICAL | `data_rbac_enabled` or `secops_ui_enabled` changed; a Data RBAC scope removed; SOAR data retention months reduced; support access turned on |
| HIGH | `triage_agent_enabled` or Gemini auto investigation changed; Gemini alert filter changed; a managed domain or pipeline removed; per-environment retention toggled; alert grouping timeframe, maximum or algorithm changed; SOC role or environment added or removed; remote agent removed |
| MEDIUM | UEBA risk defaults changed; domain, pipeline, scope or remote agent added; retention increased; remote agent state changed |
| LOW | display name, customer code or state changed; Gemini delay changed; support access turned off |

### Step 3: Evaluate
- **Healthy**: status `CLEAN`, or only changes matching an approved change ticket.
- **Warning**: MEDIUM or HIGH changes without a ticket.
- **Critical**: any CRITICAL change.

## 4. Escalation and limits
- On critical drift the agent tool records a CRITICAL to-do for `@tenant-posture-agent` in the
  Evidence Fabric. Notify the Platform Engineer and SOC Manager with the parameter, old and new
  value, and the prior baseline timestamp.
- The SDK cannot revert settings. A human makes and approves the fix, then takes a new baseline
  tagged with the change ticket.
- Lists in the snapshot are capped at 50 items, so changes beyond the first 50 pipelines, scopes
  or environments are not seen.
- On gus-sdl on 2027-01-02: instance `ACTIVE` with all three flags on; Gemini auto investigation on
  (delay `300s`, quotas 100/100); SOAR retention 12 months with per-environment retention on;
  support access `Enabled: False`; alert grouping timeframe 2 hours, maximum 20 alerts; 8 SOC
  roles, 11 environments, 0 remote agents, 0 Data RBAC scopes, 1 pipeline.
