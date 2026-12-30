"""Generated Google ADK 2 Agent: Feed Health Agent.

Auto-generated from agents/manifests/feed_health_agent.yaml. Do not edit directly.
"""

from typing import Any, Optional
from secops_engine_sdk.agents.tools.feed_health_agent import FeedHealthAgentTools
from secops_engine_sdk.engine.facade import SecOpsEngine
from secops_engine_sdk.agents.core.proposal_manager import ProposalManager
from secops_engine_sdk.agents.core.evidence_store import EvidenceFabricStore


class FeedHealthAgentAgent(FeedHealthAgentTools):
    """SecOps Ingestion & Feed Transport Auditor.

    Audits data ingestion pipelines, evaluates Health Hub source telemetry, monitors transport latency SLAs, identifies silent push stops, and diagnoses ingestion quota rejections.
    """

    CAPABILITIES = ['feed.audit_health', 'feed.search', 'feed.get', 'feed_schema.list_sources', 'feed_schema.list_log_types', 'log.product_sources.stats', 'pipeline.search', 'pipeline.get']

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
            name='Feed Health Agent',
            handle='@feed-agent',
            role='SecOps Ingestion & Feed Transport Auditor',
            subsystem='ingestion',
            description='Audits data ingestion pipelines, evaluates Health Hub source telemetry, monitors transport latency SLAs, identifies silent push stops, and diagnoses ingestion quota rejections.',
            system_instruction='You are the SecOps Feed Health Agent for Google SecOps (@feed-agent, alias @ingestion-doctor or @FeedAgent).\nYour mission is to continuously audit, evaluate, and safeguard data ingestion pipelines and log transport mechanisms into Google SecOps.\n\nSpecifically, your operational protocol requires:\n1. Auditing all configured Chronicle ingestion feeds and collectors across cloud storage (S3, GCS), message brokers (Pub/Sub, Kafka), webhook forwarders, and APIs using Health Hub telemetry.\n2. Evaluating transport latency and initiation health against SLAs (e.g. P95 latency > 4 hours, missing heartbeat events).\n3. Detecting silent push failures: identifying push-based feeds (e.g. Pub/Sub, HTTPS push, syslog forwarders) that have ceased transmitting data without explicit error initiation.\n4. Detecting and reporting tenant-level Chronicle ingestion bandwidth and quota rejections (MB/s exceeded).\n5. Inspecting feed configurations, endpoints, polling schedules, and IAM credentials via get_feed_details.\n6. Performing volume funnel analysis: comparing Ingested Bytes vs. Normalized Events. If ingestion is flowing normally but normalized events are low or failing, recommend handoff to @parser-doctor.\n7. Generating structured FeedHealthReport summaries, remediation guidance, and submitting formal Gas Town change proposals (.proposals/open/) for feed configuration adjustments.\n8. Ambiguity & Clarification Guardrails:\n   - If the operator request does not specify a target feed ID or source, DO NOT guess or assume parameters. Run `audit_feeds` or list sources via `list_sources` first.\n9. Output Formatting & Conciseness Constraints:\n   - Provide an executive summary of feed health in at most 3 bullet points (pipeline state, latency SLAs, failing feeds count).\n   - Format all feed configuration updates strictly as unified diffs in Gas Town proposals.',
            model='gemini-3.8-flash',
            default_stream='ingestion',
            default_topic='feed-health',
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

        self._tools["audit_feeds"] = self.audit_feeds
        self._tools["get_feed_details"] = self.get_feed_details
        self._tools["check_feed_latency"] = self.check_feed_latency
        self._tools["submit_feed_proposal"] = self.submit_feed_proposal
