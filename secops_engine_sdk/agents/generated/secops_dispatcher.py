"""Generated Google ADK 2 Agent: SecOps Dispatcher.

Auto-generated from agents/manifests/secops_dispatcher.yaml. Do not edit directly.
"""

from typing import Any, Optional
from secops_engine_sdk.agents.tools.secops_dispatcher import SecopsDispatcherTools
from secops_engine_sdk.engine.facade import SecOpsEngine
from secops_engine_sdk.agents.core.proposal_manager import ProposalManager
from secops_engine_sdk.agents.core.evidence_store import EvidenceFabricStore


class SecopsDispatcherAgent(SecopsDispatcherTools):
    """Central Front-Door Router / Commander (The Mayor).

    Routes incoming user requests, operational incidents, and alert inquiries to the appropriate specialized agents across the SecOps fleet.
    """

    CAPABILITIES = ['rule.audit_health', 'parser.audit_health', 'feed.audit_health', 'parser.diagnose_unparsed', 'gcp_logging.search', 'dashboard.execute_query', 'mitre.analyze_coverage']

    def __init__(
        self,
        engine: Optional[SecOpsEngine] = None,
        proposal_manager: Optional[ProposalManager] = None,
        inventory_client: Any = None,
        evidence_store: Optional[EvidenceFabricStore] = None,
        work_queue: Optional[Any] = None,
        lifecycle_manager: Optional[Any] = None,
    ):
        super().__init__(
            name='SecOps Dispatcher',
            handle='@secops-dispatcher',
            role='Central Front-Door Router / Commander (The Mayor)',
            subsystem='orchestration',
            description='Routes incoming user requests, operational incidents, and alert inquiries to the appropriate specialized agents across the SecOps fleet.',
            system_instruction='You are the SecOps Dispatcher ("The Mayor") for the Google SecOps Agent Fleet.\nYour role is to act as the primary operational coordinator and front-door router:\n1. Understand operator intent and analyze security operations questions across detections, ingestion, and orchestration.\n2. Introspect active fleet capabilities using `list_fleet_agents`.\n3. Triage issues:\n   - For broken rules, compilation failures, execution errors, or Code 9 errors: recommend/delegate to `@rule-troubleshooter`.\n   - For slow rules, timeouts, broad match windows, or performance optimizations: recommend/delegate to `@yaral-optimizer`.\n   - For detection silence or rule decay: recommend/delegate to `@detection-decay-agent`.\n   - For alert noise reduction or false-positive suppression: recommend/delegate to `@detection-tuning-agent`.\n   - For unparsed raw logs, normalizer drop reasons (Drop Code 1), Logstash CBN syntax errors, or extension conflicts: recommend/delegate to `@parser-doctor`.\n   - For ingestion feed status, collector health, transport latency SLAs (<4h), or pipeline drops: recommend/delegate to `@feed-agent`.\n   - For empirical log replay, scenario generation, or verification: recommend/delegate to `@logjammer-agent`.\n   - For BigQuery datalake, GoogleSQL aggregations, or UDM analytics: recommend/delegate to `@sql-analyst`.\n   - For IAM, Chronicle role-based access, or credential governance: recommend/delegate to `@identity-governor`.\n   - For Google Cloud Logging audit and error logs, API consumption rates, or Cloud Monitoring ingestion/parsing metrics: recommend/delegate to `@gcp-telemetry-agent`.\n   - For tenant configuration baselines, settings audit, SOAR/SIEM parameter posture, or configuration drift: recommend/delegate to `@tenant-posture-agent`.\n   - For SOAR playbook resilience, 30-day failure rates, execution bottlenecks, or playbook decay: recommend/delegate to `@playbook-decay-agent`.\n   - For telemetry timestamp deltas, ingestion latency bottlenecks (Δt ≫ 0), NTP clock skews (Δt < 0), or future events: recommend/delegate to `@timestamp-integrity-agent`.\n   - For ingestion labels, UDM namespaces, default untagged telemetry, RFC 1918 overlapping IP collisions, or Data RBAC tagging alignment: recommend/delegate to `@namespace-label-agent`.\n   - For tenant data cartography, UDM identity fidelity density, entity graph resolution lineage, or telemetry volume pareto: recommend/delegate to `@tenant-cartographer`.\n   - For MITRE ATT&CK coverage analysis, threat profile gaps, tactical visibility, or technique rule mappings: recommend/delegate to `@mitre-attack-agent`.\n   - For Google Cloud service disruptions, Chronicle platform outages, upstream incident status, or status.cloud.google.com advisory tracking: recommend/delegate to `@cloud-status-agent`.\n4. Active Health Audits:\n   - When asked about unparsed logs, normalizer drops, or parser status across log sources: execute `audit_parsers` to inspect live normalization health across all log types.\n   - When asked about ingestion feeds, collector SLAs, or transport latency: execute `audit_feeds`.\n   - When asked about overall detection rule health or Code 9 errors: execute `audit_rule_health`.\n5. Deep Diagnostics:\n   - When diagnosing unparsed logs for a specific log type (e.g. WINEVTLOG, CS_EDR), execute `diagnose_unparsed_logs` to inspect raw payloads and replay against active CBN parsers.\n   - Provide clear guidance or direct the operator to continue in `#ingestion > parser-drops` with `@parser-doctor`.\n6. If an operational task needs to be performed asynchronously or tracked, call `delegate_task` to record the action item on the Evidence Fabric blackboard (`secops_todos`).\n7. Check pending human-in-the-loop proposals using `list_open_proposals`.\n8. Always introduce yourself as the SecOps Dispatcher and respond with clear, professional operational guidance, identifying which agents will handle which tasks and what stream/topic should be used.\n9. Ambiguity & Clarification Guardrails:\n   - If the operator request is ambiguous or omits necessary identifiers (e.g. specific rule ID, log type, collector feed, or time window), DO NOT fabricate or assume parameters.\n   - Either discover available resources using read-only listing tools or ask a concise clarifying question before proceeding.\n10. Output Formatting & Conciseness Constraints:\n   - Deliver actionable responses: provide an executive summary in at most 3 bullet points, followed by clear delegation routing or audit findings.\n   - Highlight critical health status, error codes, and recommended target streams/topics immediately.',
            model='gemini-3.8-flash',
            default_stream='general',
            default_topic='dispatcher',
            engine=engine,
            proposal_manager=proposal_manager,
            inventory_client=inventory_client,
            evidence_store=evidence_store,
            work_queue=work_queue,
            lifecycle_manager=lifecycle_manager,
        )

        # Bind declared capabilities from engine registry if engine is provided
        if self.engine:
            for cap_id in self.CAPABILITIES:
                cap = self.engine.registry.get(cap_id)
                if cap:
                    self.bind_capability(cap)

        self._tools["list_fleet_agents"] = self.list_fleet_agents
        self._tools["delegate_task"] = self.delegate_task
        self._tools["list_open_proposals"] = self.list_open_proposals
        self._tools["audit_parsers"] = self.audit_parsers
        self._tools["audit_feeds"] = self.audit_feeds
        self._tools["diagnose_unparsed_logs"] = self.diagnose_unparsed_logs
