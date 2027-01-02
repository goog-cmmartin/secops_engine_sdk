# Concepts

Mental models, state transitions and data flows in Google SecOps that agents need before acting.

## Concepts directory

- [Bindplane collection architecture for Google SecOps](bindplane_telemetry_architecture.md): How Bindplane collectors and Bindplane Server get logs into Google SecOps, what replaces the deprecated forwarder, and what the SDK can and cannot see of a Bindplane...
- [Detection lifecycle for custom rules and curated detections](detection_lifecycle.md): How custom YARA-L rules and Google curated rule sets move from authoring to deployment, testing, monitoring and retirement, which SDK capabilities cover each stage,...
- [Emerging Threats (GTI threat collections) and how to query them](emerging_threats.md): What Emerging Threats entries are, the three ID forms, the silent-filter trap, tenant impact, campaign coverage and bulk IOC lookup, as verified on a live tenant.
- [Entity Identity Resolution (grouping SOAR entities into identities)](entity_identity_resolution.md): How to turn a case's SOAR involved entities into real-world identities before pivoting, using the Entity Context Graph's merged records and SecOps' alias priorities.
- [Ingestion labels, asset namespaces and Data RBAC hygiene](ingestion_labels_and_namespaces.md): What ingestion labels and asset namespaces are, why Data RBAC depends on them, how the SDK audits them, and the hygiene findings it raises.
- [Log ingestion paths and latency in Google SecOps](ingestion_pipeline_topology.md): The ways logs enter Google SecOps, the UDM timestamps that mark each stage, and which SDK capability measures delay at which point.
- [SOAR case lifecycle, alert grouping and playbook runs](soar_case_lifecycle.md): How SIEM alerts become SOAR cases, how grouping, stages and playbooks shape a case, and what closing and reopening a case actually changes.
- [SOC Functions and Roles (canonical persona model)](soc_functions_roles.md): Canonical model of what a SOC does (8 functions), who does it (8 roles), where agentic AI fits, and which SDK personas and agents map to each.
- [SOC MTTx metrics and how to measure them from SOAR case data](soc_metrics.md): Why the built-in SOAR MTTx values mislead, the recommended definitions (MTTD, MTTA, MTTC, MTTR) built on configurable stages and outcome tags, the case and...
- [UDM search lifecycle and cost in the SDK](udm_search_lifecycle.md): How search.udm and its siblings run a UDM query (validation, streaming, server caps, failure handling), which search tool fits which question, and what keeps searches...
- [SecOps identity (Google, workforce and workload federation) and role governance](workforce_identity_federation.md): How users from an external identity provider reach Google SecOps through Workforce Identity Federation, how IAM roles and Data RBAC scopes decide what they can do and...
