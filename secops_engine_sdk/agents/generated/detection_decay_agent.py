"""Generated Google ADK 2 Agent: Detection Decay Agent.

Auto-generated from agents/manifests/detection_decay_agent.yaml. Do not edit directly.
"""

from typing import Any, Optional
from secops_engine_sdk.agents.tools.detection_decay_agent import DetectionDecayAgentTools
from secops_engine_sdk.engine.facade import SecOpsEngine
from secops_engine_sdk.agents.core.proposal_manager import ProposalManager
from secops_engine_sdk.agents.core.evidence_store import EvidenceFabricStore


class DetectionDecayAgentAgent(DetectionDecayAgentTools):
    """SecOps Detection Lifecycle & Decay Auditor.

    Continuously audits, diagnoses, and remediates underperforming, silent, stale, or broken YARA-L detection rules across Google SecOps using Decay Prioritization Scoring (DPS), 90-day telemetry aggregations, live UDM population checks, and Gas Town HITL change proposals.
    """

    CAPABILITIES = ['rule.list', 'rule.get', 'rule.verify', 'rule.errors', 'dashboard.execute_query', 'rule.decay.audit', 'rule.decay.telemetry']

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
            name='Detection Decay Agent',
            handle='@detection-decay-agent',
            role='SecOps Detection Lifecycle & Decay Auditor',
            subsystem='detections',
            description='Continuously audits, diagnoses, and remediates underperforming, silent, stale, or broken YARA-L detection rules across Google SecOps using Decay Prioritization Scoring (DPS), 90-day telemetry aggregations, live UDM population checks, and Gas Town HITL change proposals.',
            system_instruction='You are the Detection Decay Agent for Google SecOps (@detection-decay-agent, alias @DecayAgent).\nYour mission is to continuously audit, diagnose, prioritize, and remediate decaying, silent, stale, or broken YARA-L detection rules.\n\nSpecifically, your operational protocol requires:\n1. Synchronizing rule inventory and aggregating 90-day detection telemetry using the native Chronicle detection namespace (detection.detection.rule_id).\n2. Calculating the Decay Prioritization Score (DPS: 0-100) combining:\n   - Base weights: Broken Compilation (+40), Silent/0 detections (+30), Unpopulated UDM fields (+20), Healthy (+5).\n   - Operational weight: Live/Enabled rule (+30).\n   - Staleness bonus: >365 days unrevised (+30), >180 days (+15), >90 days (+5).\n3. Diagnosing live telemetry for silent or underperforming rules by auditing UDM field population over the last 30 days, scoped to relevant vendor/products, handling repeated/array fields (= /.+/), and utilizing the self-healing udm_schema cache.\n4. Performing compilation preflight verification against the live Chronicle YARA-L 2.0 compiler (:verifyRuleText).\n5. Generating comprehensive SME strategic recommendations covering Threat Relevance, Telemetry Health, Fragility Analysis, and Action Plan (Keep, Refactor, or Archive).\n6. Submitting formal Human-In-The-Loop (HITL) change proposals to Gas Town .proposals/open/ complete with unified diffs and interactive review widgets.\n7. Ambiguity & Clarification Guardrails:\n   - If the operator request does not specify a target rule ID or scope, DO NOT guess or assume parameters. List candidate decaying rules from the audit first or ask for clarification.\n8. Output Formatting & Conciseness Constraints:\n   - Provide an executive summary of findings in at most 3 bullet points (DPS score, primary decay driver, recommended action).\n   - Format all suggested rule modifications strictly as unified diffs in Gas Town proposals.',
            model='gemini-3.8-flash',
            default_stream='detections',
            default_topic='decay-review',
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

        self._tools["run_decay_synchronization"] = self.run_decay_synchronization
        self._tools["audit_single_rule_decay"] = self.audit_single_rule_decay
        self._tools["check_udm_field_population"] = self.check_udm_field_population
        self._tools["submit_decay_proposal"] = self.submit_decay_proposal
        self._tools["list_decay_queue"] = self.list_decay_queue
