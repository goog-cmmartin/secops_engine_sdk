# Personas

Operational roles, mandates, authority tiers, and assigned procedures within the SecOps Engine SDK.
Roles and responsibilities follow the canonical model in
[SOC Functions and Roles](../concepts/soc_functions_roles.md).

These personas are optional reference setups. `build_persona_toolset(engine, "<persona>")` builds a
toolset from a persona's `agent_writes` and `agent_pinned_params`; you can also call the engine
directly, or wrap any capabilities in your own skill, MCP server or `build_registry_toolset`
call, and none of the persona limits apply. The write safeguards inside each capability
(confirmation gates, tenant validation, read-back) always apply.

`scripts/validate_knowledge.py` checks the bundled personas for consistency: a workflow in
`agent_writes` that can perform a write another capability owns (for example
`case.ai_investigate` changing alert priority) needs that capability in `agent_writes` too, or the
controlling parameter pinned off in `agent_pinned_params`. The check runs in CI only.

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
