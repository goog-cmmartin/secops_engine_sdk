# Personas

Operational roles, mandates, authority tiers, and assigned procedures within the SecOps Engine SDK.
Roles and responsibilities follow the canonical model in
[SOC Functions and Roles](../concepts/soc_functions_roles.md).

## Personas Directory

### Reactive
- [Tier 1 SOC Analyst](tier1_analyst.md): Triages the case queue and decides what is real.
- [Tier 2 SOC Analyst](tier2_analyst.md): Investigates escalations in depth and decides on incident declaration.
- [Incident Responder](incident_responder.md): Owns declared incidents; proposes containment for approval by a second analyst (Tier 2, IR or SOC Manager).

### Proactive
- [Threat Hunter](threat_hunter.md): Finds threats no rule caught.
- [Threat Intelligence Analyst](ti_analyst.md): Decides which threats apply and turns intel into indicators and hypotheses.

### Improve
- [Detection Engineer](detection_engineer.md): Owns YARA-L rule health, tuning, MITRE coverage, and SOAR automation.
- [SOC Manager](soc_manager.md): Owns metrics, reporting and governance; approves response actions.

### Foundation (Platform)
- [Platform Engineer](platform_engineer.md): Owns tenant configuration posture, workforce identity federation, UDM performance, and GCP infrastructure.
- [Ingestion Specialist](ingestion_specialist.md): Owns feed health, BindPlane agent fleet rollout, log parser errors, and timestamp integrity.
