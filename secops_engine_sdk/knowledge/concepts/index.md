# Concepts

Foundational mental models, schemas, state transitions, and system topologies for Google SecOps.

## Concepts Directory

- [BindPlane Telemetry Architecture](bindplane_telemetry_architecture.md): Collector topology, agent fleet communication, and OpenTelemetry pipeline to Google SecOps.
- [Detection Lifecycle](detection_lifecycle.md): YARA-L 2 rule compilation, retroactive hunts, execution frequency, and alert generation.
- [Emerging Threats](emerging_threats.md): GTI campaigns, reports and operations; ID forms, the silent-filter trap, tenant impact, coverage and IOC lookup.
- [Entity Identity Resolution](entity_identity_resolution.md): Grouping SOAR entities into real-world identities with the Entity Context Graph before pivoting.
- [Ingestion Pipeline Topology](ingestion_pipeline_topology.md): End-to-end ingestion flow from forwarder to parser, normalization, and indexing.
- [SOC MTTx Metrics](soc_metrics.md): Recommended MTTD/MTTA/MTTC/MTTR definitions on configurable stages and outcome tags, and the case data limits.
- [SOC Functions and Roles](soc_functions_roles.md): Canonical model of SOC functions, roles, responsibilities, and where agentic AI fits.
- [SOAR Case Lifecycle](soar_case_lifecycle.md): Case creation, alert grouping, priority assignment, SLA countdowns, and closure.
- [UDM Search Lifecycle](udm_search_lifecycle.md): Query compilation, index routing, partition pruning, and pagination semantics.
- [Workforce Identity Federation](workforce_identity_federation.md): Identity federation between external IdPs, Google Cloud IAM, and Google SecOps RBAC.
