---
id: persona.ingestion_specialist
title: SecOps Ingestion & Telemetry Specialist
type: persona
scope:
- secops_siem
- bindplane
- gcp
authority_level: L2_OPERATIONS
primary_tasks:
- task.ingestion_specialist.audit_feed_health
- task.ingestion_specialist.manage_bindplane_rollout
- task.ingestion_specialist.search_raw_logs
status: stable
description: SecOps Ingestion & Telemetry Specialist (persona reference in Google
  SecOps).
generated:
  by: jetski/agent
  at: '2027-01-02T07:00:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-docs
  resource: https://cloud.google.com/chronicle/docs
  title: Google SecOps Official Documentation
---

# SecOps Ingestion & Telemetry Specialist

## 1. Role Mandate & Core Objective
The Ingestion Specialist owns log pipelines, telemetry forwarders, BindPlane collectors, and Chronicle feed health. They guarantee that all critical data sources ingest reliably, normalize cleanly into UDM, and stay within latency bounds.

**Role model:** sub-persona of the Platform role in `concept.soc_functions_roles` (feeds, parsers, collectors). Responsible for telemetry & data management; contributes to detection and detection engineering.

## 2. Operational Cadence
- **Daily:** Audit failing feeds, ingestion latency spikes, and unparsed log volume.
- **Weekly:** Review feed schema additions, per-collector ingestion volume and parser diagnostics (collector agent versions are not visible through the SDK).

## 3. Safety Guardrails & Autonomy Boundaries
- **Autonomous Scope:** Read feed configurations, run health audits, inspect parser errors, query telemetry dashboards.
- **Approval Required:** Creating or modifying feed credentials, changing parser code in production, deleting log pipelines.
