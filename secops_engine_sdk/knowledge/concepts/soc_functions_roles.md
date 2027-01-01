---
id: concept.soc_functions_roles
title: SOC Functions and Roles (canonical persona model)
type: concept
applies_to:
- secops_siem
- secops_soar
related_features:
- feature.soar.case_management
- feature.siem.rules_engine
tags:
- soc
- personas
- roles
- responsibilities
status: stable
description: Canonical model of what a SOC does (8 functions), who does it (8 roles),
  where agentic AI fits, and which SDK personas and agents map to each.
generated:
  by: jetski/agent
  at: '2027-01-01T10:30:00Z'
verified:
- by: human:cmmartin
  at: '2027-01-01T10:27:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: soc-functions-roles-matrix
  resource: 'SOC: Functions x Roles (cmmartin, internal slide)'
  title: 'SOC: Functions x Roles. What a SOC does, who does it, and where AI fits'
---

# SOC Functions and Roles

This is the canonical role model for the SDK's personas. Every persona in
`knowledge/personas/` maps to one role below, and every task belongs to a persona.

## 1. Principle

**Agentic AI is responsible for analysis. It is never accountable for response.**

Agents read, correlate, investigate and propose. A named human role approves every
response action. In the SDK this is enforced by:

- writes excluded from the default agent toolset (opt-in per tool);
- confirmation gates on bulk writes, tenant validation before writes, and read-back after;
- remediation plans that need an explicit execute call, and manual SOAR actions left
  out entirely (see `docs/MCP_PARITY.md`).

## 2. Functions × roles

Key: **R** responsible, **A** accountable (approves), **C** contributes.

| Group | Function | Tier 1 | Tier 2 | IR / T3 | Detect Eng | Hunter | TI Analyst | Platform | SOC Mgr | Agentic AI |
|---|---|---|---|---|---|---|---|---|---|---|
| Foundation | Telemetry & data management | | | | C | | | **R** | | enriches |
| Reactive | Detection | C | | | **R** | C | C | C | | monitors |
| Reactive | Triage & investigation | **R** | **R** | C | | | C | | | investigates |
| Reactive | Incident response | | C | **R** | | | | | **A** | proposes |
| Proactive | Threat hunting | | | C | C | **R** | C | | | hunts |
| Proactive | Threat intelligence | C | C | C | C | C | **R** | | | correlates |
| Improve | Detection engineering & automation | C | | | **R** | C | | C | | tunes, generates |
| Improve | Metrics, reporting, governance | | | | | | | | **R** | reports |

The source matrix also names the CISO as accountable for incident response and
governance. The CISO is out of scope for SDK personas because they don't operate the
SDK; SOC Mgr is the highest approver modelled here.

**Approval in practice:** a response action needs a second analyst other than the one
proposing it: a Tier 2 or IR peer, or the SOC Manager. The harness obtains that approval
(so the process can match each SOC); the SDK call records it with `confirm=True`.

**Adjacent inputs (consumed, not owned):** vulnerability and exposure management,
identity, asset inventory, red and purple team, GRC. The SDK consumes identity and
asset context through the UDM entity graph.

## 3. Roles → SDK personas

| Role | Persona | Authority |
|---|---|---|
| Tier 1 | `persona.tier1_analyst` | L1_TRIAGE |
| Tier 2 | `persona.tier2_analyst` | L2_OPERATIONS |
| IR / T3 | `persona.incident_responder` | L2_OPERATIONS |
| Detect Eng | `persona.detection_engineer` (also owns SOAR automation) | L2_OPERATIONS |
| Hunter | `persona.threat_hunter` | L2_OPERATIONS |
| TI Analyst | `persona.ti_analyst` | L2_OPERATIONS |
| Platform | `persona.platform_engineer` (tenant, identity, GCP) and `persona.ingestion_specialist` (feeds, parsers, collectors) | L2_OPERATIONS |
| SOC Mgr | `persona.soc_manager` | AUDITOR (approves; agents only report) |

## 4. Functions → SDK agents

The 22 ADK agents in `agents/manifests/`, by the function they serve:

| Function | Agents |
|---|---|
| Telemetry & data management | feed_health, parser_health, raw_log, timestamp_integrity, namespace_label, log_cost, gcp_telemetry, tenant_cartographer, identity_governor, tenant_posture, cloud_status |
| Detection | rule_troubleshooter, detection_decay |
| Triage & investigation | none |
| Incident response | none |
| Threat hunting | none (sql_analyst helps with queries) |
| Threat intelligence | none |
| Detection engineering & automation | detection_tuning, rule_conflict, yaral_optimizer, logjammer, mitre_attack, playbook_decay |
| Metrics, reporting, governance | soc_briefing |
| Routing (all functions) | secops_dispatcher, sql_analyst |

The Reactive and Proactive rows have no agents yet, although the SDK's capabilities for
triage and investigation are strong. Closing that gap is tracked in the persona review.
