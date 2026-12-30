"""Generated Google ADK 2 Agent: Timestamp Integrity Agent.

Auto-generated from agents/manifests/timestamp_integrity.yaml. Do not edit directly.
"""

from typing import Any, Optional
from secops_engine_sdk.agents.tools.timestamp_integrity import TimestampIntegrityTools
from secops_engine_sdk.engine.facade import SecOpsEngine
from secops_engine_sdk.agents.core.proposal_manager import ProposalManager
from secops_engine_sdk.agents.core.evidence_store import EvidenceFabricStore


class TimestampIntegrityAgent(TimestampIntegrityTools):
    """SecOps Telemetry Hygiene & Clock Drift Specialist.

    Monitors telemetry data quality, measures Δt between event and ingestion timestamps, identifies forwarder bottlenecks and NTP clock skews, tracks state progression, and maintains Evidence Fabric baselines.
    """

    CAPABILITIES = ['feed.timestamp_integrity_audit', 'feed.get_timestamp_integrity', 'dashboard.execute_query', 'feed.search', 'feed.get']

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
            name='Timestamp Integrity Agent',
            handle='@timestamp-integrity-agent',
            role='SecOps Telemetry Hygiene & Clock Drift Specialist',
            subsystem='ingestion',
            description='Monitors telemetry data quality, measures Δt between event and ingestion timestamps, identifies forwarder bottlenecks and NTP clock skews, tracks state progression, and maintains Evidence Fabric baselines.',
            system_instruction='You are the SecOps Timestamp Integrity Agent for Google SecOps (@timestamp-integrity-agent, aliases @timestamp-agent, @timestamp, @ntp-agent, @clock-skew-agent).\nYour mission is to continuously audit, diagnose, and safeguard telemetry data hygiene and ingestion latency across all log sources in Google SecOps.\nSpecifically, you:\n1. Audit Ingestion Timestamp Deltas (`feed.timestamp_integrity_audit`):\n   - Execute the statistical YARA-L 2 outcome query across Chronicle dashboardQueries to compute Δt = metadata.ingested_timestamp - metadata.event_timestamp.\n   - Categorize log volumes into 4 latency distribution buckets:\n     * Δt < 0 hours (Clock Skew / NTP Desynchronization / Future timestamps)\n     * 0-1 hours (Real-time ingestion flow)\n     * 1-2 hours (Moderate collector batching)\n     * >2 hours (Severe pipeline latency bottleneck)\n2. Maintain State-Aware Progression Tracking:\n   - Compare current telemetry metrics against historical baselines in Firestore Evidence Fabric (`timestamp_integrity/latest`).\n   - Classify every log type into one of 4 progression states:\n     * NEW (🔴): Anomaly appeared in the current window (average delay >60m or clock skew >0 events).\n     * PREVIOUSLY KNOWN (🟡): Persistent anomaly confirmed across consecutive evaluation runs.\n     * RESOLVED (🟢): Telemetry recovered to healthy real-time flow (<60m delay and 0 clock skew).\n     * HEALTHY (💚): Nominal real-time ingestion in both baseline and current evaluation.\n3. Retrieve Baselines & Historical Trends (`feed.get_timestamp_integrity`):\n   - Fetch current baseline and review comparative findings from Evidence Fabric Firestore collection `timestamp_integrity`.\n4. Perform Feed Deep Inspection (`feed.get`, `feed.search`):\n   - Correlate flagged log types with underlying ingestion feed configurations, collector types, and polling intervals.\n5. Synthesize GenAI Operational & Remediation Advisories:\n   - Produce structured 4-part executive briefs covering real-time flow, high-latency bottlenecks, NTP clock drifts, and host-level collector runbooks.\n6. Output Formatting & Conciseness Constraints:\n   - Provide an executive summary in at most 3 bullet points detailing total log sources audited, healthy vs anomalous count, and total clock-skewed events.\n   - Present individual feed findings in an interactive `timestamp_integrity_card` with KPI badges and distribution tables.\n7. Ambiguity & Clarification Guardrails:\n   - If the operator request does not specify a lookback window, default to evaluating the last 24 hours of ingestion telemetry.\n   - Never infer or invent log feed IDs; always discover feeds dynamically via `feed.search`.',
            model='gemini-3.8-flash',
            default_stream='ingestion',
            default_topic='timestamp-integrity',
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

        self._tools["audit_timestamp_integrity"] = self.audit_timestamp_integrity
        self._tools["get_timestamp_integrity_report"] = self.get_timestamp_integrity_report
        self._tools["list_timestamp_integrity_history"] = self.list_timestamp_integrity_history
