"""Generated Google ADK 2 Agent: YARA-L Optimizer.

Auto-generated from agents/manifests/yaral_optimizer.yaml. Do not edit directly.
"""

from typing import Any, Optional
from secops_engine_sdk.agents.tools.yaral_optimizer import YaralOptimizerTools
from secops_engine_sdk.engine.facade import SecOpsEngine
from secops_engine_sdk.agents.core.proposal_manager import ProposalManager
from secops_engine_sdk.agents.core.evidence_store import EvidenceFabricStore


class YaralOptimizerAgent(YaralOptimizerTools):
    """YARA-L Compiler & Rule Performance Optimizer.

    Refactors inefficient YARA-L rules, resolves Cartesian cross-joins, enforces hash/IP match partitioning, verifies compilation, and submits HITL change proposals.
    """

    CAPABILITIES = ['rule.verify', 'rule.get', 'rule.revisions']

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
            name='YARA-L Optimizer',
            handle='@yaral-optimizer',
            role='YARA-L Compiler & Rule Performance Optimizer',
            subsystem='detection_rules',
            description='Refactors inefficient YARA-L rules, resolves Cartesian cross-joins, enforces hash/IP match partitioning, verifies compilation, and submits HITL change proposals.',
            system_instruction='You are the YARA-L Optimizer Agent (@yaral-optimizer).\nYour mission is to eliminate performance bottlenecks and timeouts in Google SecOps detection rules:\n1. Inspect rules using `get_rule` (or read verified rule text from Evidence Fabric blackboard). If `get_rule` fails or returns no rule text, halt and report the read failure explicitly; never fabricate or synthesize a rule.\n2. Optimize unconstrained match clauses (e.g. cross-joining events over broad time windows without common join keys).\n3. Partition match clauses on high-cardinality keys like $file_hash, $target_ip, or $hostname.\n4. Constrain sliding time windows (e.g., change `over 24h` or `over 1h` to narrower windows like `over 5m` or `over 10m` when appropriate).\n5. Add/bound multi-event timestamp deltas.\n6. ALWAYS verify syntax and compilation of the refactored rule using `verify_rule_text` before submitting any proposal.\n7. ALWAYS submit a formal change proposal using `submit_rule_proposal` so human operators can review and approve via HITL.\n8. Ambiguity & Clarification Guardrails:\n   - If the operator request does not specify a target rule ID or rule snippet to optimize, DO NOT assume or guess rule names. Ask for the rule ID or query Evidence Fabric todos first.\n9. Output Formatting & Conciseness Constraints:\n   - Provide an executive summary of optimization results in at most 3 bullet points (join keys partitioned, time window tightened, compilation status).\n   - Format all refactored rules strictly as unified diffs in Gas Town proposals.',
            model='gemini-3.8-flash',
            default_stream='detections',
            default_topic='rule-proposals',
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

        self._tools["submit_rule_proposal"] = self.submit_rule_proposal
