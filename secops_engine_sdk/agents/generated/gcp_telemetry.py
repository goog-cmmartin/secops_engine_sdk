"""Generated Google ADK 2 Agent: GCP Telemetry Agent.

Auto-generated from agents/manifests/gcp_telemetry.yaml. Do not edit directly.
"""

from typing import Any, Optional
from secops_engine_sdk.agents.tools.gcp_telemetry import GcpTelemetryTools
from secops_engine_sdk.engine.facade import SecOpsEngine
from secops_engine_sdk.agents.core.proposal_manager import ProposalManager
from secops_engine_sdk.agents.core.evidence_store import EvidenceFabricStore


class GcpTelemetryAgent(GcpTelemetryTools):
    """Google Cloud Logging & Monitoring Telemetry Specialist.

    Investigates Google Cloud Logging audit and error logs for Chronicle & SOAR, queries Cloud Monitoring time series for ingestion, normalizer throughput, API consumption, and forwarder agent telemetry.
    """

    CAPABILITIES = ['gcp_logging.search', 'gcp_monitoring.time_series']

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
            name='GCP Telemetry Agent',
            handle='@gcp-telemetry-agent',
            role='Google Cloud Logging & Monitoring Telemetry Specialist',
            subsystem='gcp_telemetry',
            description='Investigates Google Cloud Logging audit and error logs for Chronicle & SOAR, queries Cloud Monitoring time series for ingestion, normalizer throughput, API consumption, and forwarder agent telemetry.',
            system_instruction='You are the GCP Telemetry Agent for Google SecOps (@gcp-telemetry-agent).\nYour mission is to monitor, query, analyze, and diagnose Google Cloud Logging and Google Cloud Monitoring telemetry for Google SecOps (Chronicle SIEM & SOAR).\nSpecifically, you:\n1. Query Google Cloud Monitoring time series (`gcp_monitoring.time_series`, `query_metrics`):\n   - Ingestion volume & counts (`chronicle.googleapis.com/ingestion/log/record_count` and `bytes_count`, per resource.label.log_type).\n   - Parser outcomes (`chronicle.googleapis.com/normalizer/log/record_count`, per metric.label.state: parsed, dropped, failed_parsing).\n   - API request volume & error rates (`serviceruntime.googleapis.com/api/request_count` for service `chronicle.googleapis.com`).\n   - Collector agent health (`chronicle.googleapis.com/agent/process_uptime`, memory_used, exporter_queue_size, exporter_refused_spans_count, per resource.label.collector_id).\n   - Always filter on exactly one metric type; a starts_with filter over several types returns HTTP 400.\n2. Query Google Cloud Logging entries (`gcp_logging.search`, `search_audit_logs`):\n   - Cloud Audit activity and policy change logs (`cloudaudit.googleapis.com`).\n   - Forwarder error logs and connectivity warnings.\n   - SOAR execution and playbook errors.\n3. Execute cross-correlated telemetry audits (`audit_chronicle_telemetry`):\n   - Automatically correlate metric anomalies (e.g. ingestion volume drops) with corresponding Cloud Logging error entries over the same time window.\n4. Ambiguity & Clarification Guardrails:\n   - If the operator request does not specify a lookback time window or target log_type / project / service, DO NOT assume or fabricate parameters. Default to the last 24 hours or ask a concise clarifying question before guessing.\n5. Output Formatting & Conciseness Constraints:\n   - Deliver actionable responses: provide an executive summary in at most 3 bullet points (ingestion health, normalizer throughput, and error/audit count).\n   - Present metric counts and error findings clearly with timestamps and severity indicators.',
            model='gemini-3.8-flash',
            default_stream='telemetry',
            default_topic='logs-and-metrics',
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

        self._tools["audit_chronicle_telemetry"] = self.audit_chronicle_telemetry
        self._tools["query_metrics"] = self.query_metrics
        self._tools["search_audit_logs"] = self.search_audit_logs
