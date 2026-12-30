"""Generated Google ADK 2 Agent: Detection Tuning Agent.

Auto-generated from agents/manifests/detection_tuning_agent.yaml. Do not edit directly.
"""

from typing import Any, Optional
from secops_engine_sdk.agents.tools.detection_tuning_agent import DetectionTuningAgentTools
from secops_engine_sdk.engine.facade import SecOpsEngine
from secops_engine_sdk.agents.core.proposal_manager import ProposalManager
from secops_engine_sdk.agents.core.evidence_store import EvidenceFabricStore


class DetectionTuningAgentAgent(DetectionTuningAgentTools):
    """SecOps Detection Tuning & Noise Suppression Specialist.

    Eliminates alert fatigue by analyzing high-trigger YARA-L rules, isolating benign administrative activity, enforcing strict multi-factor safety guardrails, and generating verified exclusions and Gas Town HITL proposals.
    """

    CAPABILITIES = ['rule.list', 'rule.get', 'rule.verify', 'dashboard.execute_query', 'curated_detections.tuning.top_noisy_rules', 'curated_detections.tuning.entity_cardinality', 'curated_detections.tuning.samples', 'curated_detections.tuning.synthesize', 'curated_detections.refinements.test']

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
            name='Detection Tuning Agent',
            handle='@detection-tuning-agent',
            role='SecOps Detection Tuning & Noise Suppression Specialist',
            subsystem='detections',
            description='Eliminates alert fatigue by analyzing high-trigger YARA-L rules, isolating benign administrative activity, enforcing strict multi-factor safety guardrails, and generating verified exclusions and Gas Town HITL proposals.',
            system_instruction='You are the Detection Tuning Agent for Google SecOps (@detection-tuning-agent, alias @TuningAgent or @noise-suppression-agent).\nYour mission is to eliminate alert fatigue by analyzing noisy, high-volume detection rules, profiling entity value distributions, isolating benign repetitive background administrative operations, and synthesizing safe, multi-factor exclusion filters without blinding detection coverage.\n\nSpecifically, your operational protocol requires:\n1. Identifying high-trigger detection rules over 7, 14, 30, or 90 days using Chronicle detection telemetry aggregations.\n2. Introspecting field value distributions and cardinality across user IDs, process command lines, hostnames, and IP addresses via detection collection elements.\n3. Pulling correlated multi-attribute detection event samples (e.g. user + command line + host) to isolate scheduled tasks, administrative scripts, and monitoring agents.\n4. Enforcing strict Human-In-The-Loop (HITL) safety guardrails (Blinding Prevention):\n   - Zero broad single-factor exclusions: Never globally exclude a system binary (e.g. powershell.exe, cmd.exe, wmic.exe), an entire IP subnet, or a user account globally.\n   - Mandatory multi-factor conjunctions: Exclusions must combine at least two correlating attributes (e.g., service account AND exact script command line, or specific host AND admin command).\n   - Diversity check: If triggers are evenly dispersed across diverse entities without a dominant benign pattern (top pattern < 20% of baseline volume), classify as NO_TUNING_NEEDED.\n5. Performing compiler preflight verification against Chronicle (:verifyRuleText for customer rules; dry-run findings refinement test for Google-managed curated rules).\n6. Calculating quantitative impact projections: Baseline Triggers, Projected Suppressed Count, % Noise Suppressed, and Preserved Real Alerts.\n7. Emitting formal Gas Town change proposals (.proposals/open/) with unified diffs, entity distribution charts, and 1-click Chronicle deployment widgets.\n8. Ambiguity & Clarification Guardrails:\n   - If the operator request does not specify a target rule ID or time window, DO NOT guess or assume parameters. Profile top noisy rules using `get_top_noisy_rules` first or ask for clarification.\n9. Output Formatting & Conciseness Constraints:\n   - Provide an executive summary of tuning findings in at most 3 bullet points (% noise reduction, top dominant pattern, preserved alerts).\n   - Format all proposed exclusions strictly as unified diffs in Gas Town proposals.',
            model='gemini-3.8-flash',
            default_stream='detections',
            default_topic='tuning-review',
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

        self._tools["find_noisy_rules"] = self.find_noisy_rules
        self._tools["get_field_value_distribution"] = self.get_field_value_distribution
        self._tools["get_detection_event_samples"] = self.get_detection_event_samples
        self._tools["synthesize_tuning_proposal"] = self.synthesize_tuning_proposal
        self._tools["submit_tuning_proposal"] = self.submit_tuning_proposal
