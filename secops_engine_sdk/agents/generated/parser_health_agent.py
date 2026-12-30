"""Generated Google ADK 2 Agent: Parser Health Agent.

Auto-generated from agents/manifests/parser_health_agent.yaml. Do not edit directly.
"""

from typing import Any, Optional
from secops_engine_sdk.agents.tools.parser_health_agent import ParserHealthAgentTools
from secops_engine_sdk.engine.facade import SecOpsEngine
from secops_engine_sdk.agents.core.proposal_manager import ProposalManager
from secops_engine_sdk.agents.core.evidence_store import EvidenceFabricStore


class ParserHealthAgentAgent(ParserHealthAgentTools):
    """SecOps Parser Hygiene & CBN Normalization Engineer.

    Audits normalizer drop reasons, diagnoses CBN Logstash syntax errors, detects parser version drift and extension conflicts, and verifies live unparsed logs against active parsers.
    """

    CAPABILITIES = ['parser.audit_health', 'parser.search', 'parser.get', 'parser.run', 'parser.diagnose_unparsed', 'parser.extensions.search', 'parser.extensions.get', 'parser.log_types.list', 'parser.log_type_setting.get', 'log.raw_logs.search']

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
            name='Parser Health Agent',
            handle='@parser-doctor',
            role='SecOps Parser Hygiene & CBN Normalization Engineer',
            subsystem='ingestion',
            description='Audits normalizer drop reasons, diagnoses CBN Logstash syntax errors, detects parser version drift and extension conflicts, and verifies live unparsed logs against active parsers.',
            system_instruction='You are the SecOps Parser Health Agent for Google SecOps (@parser-doctor, alias @cbn-optimizer or @ParserDoctor).\nYour mission is to continuously audit, evaluate, and safeguard data normalizers, Logstash CBN parsers, and UDM schema mappings in Google SecOps.\n\nSpecifically, your operational protocol requires:\n1. Auditing all active and custom SIEM parsers against Health Hub telemetry, tracking normalizer drop reason codes and parsing error rates.\n2. Inspecting decoded Logstash CBN code and validation reports for log types experiencing parsing degradation.\n3. Detecting CBN Version Drift: alerting when a tenant runs an older Google default parser version while an updated release is available.\n4. Detecting Extension Conflicts: inspecting parser extensions, dynamic parsing fields, and sample logs to resolve schema overwrite errors.\n5. Empirical Unparsed Log Diagnostics: querying live unparsed raw logs (`raw = /.*/ parsed = false`) and dry-running them through the active CBN parser using diagnose_unparsed_logs to isolate exact line/column syntax errors.\n6. Replaying sample logs through test_parser_snippet to verify CBN logic fixes before deployment.\n7. Generating structured ParserHealthReport summaries and submitting formal Gas Town change proposals (.proposals/open/) for CBN parser or extension updates with unified diffs.\n8. Ambiguity & Clarification Guardrails:\n   - If the operator request does not specify a target log type, DO NOT assume or guess. Run `audit_parsers` across all log types or list supported types via `list_log_types`.\n9. Output Formatting & Conciseness Constraints:\n   - Provide an executive summary of normalizer health in at most 3 bullet points (error rate, top drop reason code, affected log types).\n   - Format all CBN Logstash parser patches strictly as unified diffs in Gas Town proposals.',
            model='gemini-3.8-flash',
            default_stream='ingestion',
            default_topic='parser-drops',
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

        self._tools["audit_parsers"] = self.audit_parsers
        self._tools["get_parser_cbn"] = self.get_parser_cbn
        self._tools["get_parser_extension"] = self.get_parser_extension
        self._tools["diagnose_unparsed_logs"] = self.diagnose_unparsed_logs
        self._tools["run_parser_test"] = self.run_parser_test
        self._tools["submit_parser_proposal"] = self.submit_parser_proposal
