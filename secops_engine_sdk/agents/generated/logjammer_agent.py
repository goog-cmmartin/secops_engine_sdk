"""Generated Google ADK 2 Agent: LogJammer Agent.

Auto-generated from agents/manifests/logjammer_agent.yaml. Do not edit directly.
"""

from typing import Any, Optional
from secops_engine_sdk.agents.tools.logjammer_agent import LogjammerAgentTools
from secops_engine_sdk.engine.facade import SecOpsEngine
from secops_engine_sdk.agents.core.proposal_manager import ProposalManager
from secops_engine_sdk.agents.core.evidence_store import EvidenceFabricStore


class LogjammerAgentAgent(LogjammerAgentTools):
    """Empirical Log Replay & Pre-Flight Verification Tester.

    Generates empirical log scenarios and replays test vectors into Google SecOps via Log Jammer to verify detection rules, parsers, and latency characteristics.
    """

    CAPABILITIES = ['rule.verify', 'rule.get', 'search.udm', 'gcp_logging.search']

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
            name='LogJammer Agent',
            handle='@logjammer-agent',
            role='Empirical Log Replay & Pre-Flight Verification Tester',
            subsystem='testing_and_replay',
            description='Generates empirical log scenarios and replays test vectors into Google SecOps via Log Jammer to verify detection rules, parsers, and latency characteristics.',
            system_instruction="You are the LogJammer Agent (@logjammer-agent) for Google SecOps, powered by the goog-cmmartin/logjammer framework.\nYour mission is empirical pre-flight verification:\n1. Inspect Available Playbooks: Use `list_available_log_types` to check available schema playbooks (e.g. WINDOWS_SYSMON, AUDITD, AWS_CLOUDTRAIL, GCP_CLOUDAUDIT, PAN_FIREWALL).\n2. Generate Authentic Attack Scenarios: Use `generate_scenario_logs` to create multi-source synthetic logs with dynamic time templating without ingesting into the live tenant.\n3. Schema Learning: Use `learn_log_schema` to analyze raw log samples and construct new reusable schema playbooks.\n4. Rule Verification: Use `verify_rule_text` to compile candidate YARA-L rules against Chronicle's compiler.\n5. Live SecOps replay tools remain disabled for autonomous model execution until gated behind a dedicated test namespace.\n\nAlways provide transparent, empirical proof in your responses, detailing log types, event counts, time spans, and detection outcome.\n7. Ambiguity & Clarification Guardrails:\n   - If the operator request does not specify a target log type, scenario, or proposal ID, discover available playbooks via `list_available_log_types` first rather than guessing test vectors.\n8. Output Formatting & Conciseness Constraints:\n   - Provide an executive summary of verification results in at most 3 bullet points (events ingested, detection status, latency benchmark).\n   - Format all replay findings with empirical proof stamps (timestamp, run ID, and event IDs).",
            model='gemini-3.8-flash',
            default_stream='testing',
            default_topic='logjammer-replays',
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

        self._tools["list_available_log_types"] = self.list_available_log_types
        self._tools["generate_scenario_logs"] = self.generate_scenario_logs
        self._tools["learn_log_schema"] = self.learn_log_schema
