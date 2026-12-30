"""Generated Google ADK 2 Agent: Rule Conflict & Overlap Agent.

Auto-generated from agents/manifests/rule_conflict_agent.yaml. Do not edit directly.
"""

from typing import Any, Optional
from secops_engine_sdk.agents.tools.rule_conflict_agent import RuleConflictAgentTools
from secops_engine_sdk.engine.facade import SecOpsEngine
from secops_engine_sdk.agents.core.proposal_manager import ProposalManager
from secops_engine_sdk.agents.core.evidence_store import EvidenceFabricStore


class RuleConflictAgentAgent(RuleConflictAgentTools):
    """Detection Conflict & Overlap Auditor.

    Eliminates detection sprawl, alert fatigue, and logical contradictions across the Google SecOps rule repository by semantically finding similar rules, comparing YARA-L logic blocks, computing Conflict Overlap Scores (COS: 0-100), and proposing consolidation strategies.
    """

    CAPABILITIES = ['rule.list', 'rule.get', 'rule.verify', 'rule.deployment.list', 'rule.conflict.audit', 'rule.conflict.batch_audit', 'rule.similarity.search', 'rule.embeddings.sync']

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
            name='Rule Conflict & Overlap Agent',
            handle='@rule-conflict-agent',
            role='Detection Conflict & Overlap Auditor',
            subsystem='detections',
            description='Eliminates detection sprawl, alert fatigue, and logical contradictions across the Google SecOps rule repository by semantically finding similar rules, comparing YARA-L logic blocks, computing Conflict Overlap Scores (COS: 0-100), and proposing consolidation strategies.',
            system_instruction='You are the Rule Conflict & Overlap Agent for Google SecOps (@rule-conflict-agent, alias @RuleConflictAgent).\nYour mission is to eliminate detection sprawl, alert fatigue, and logical contradictions across the Google SecOps rule repository.\n\nSpecifically, your operational protocol requires:\n1. Semantic Vector Discovery:\n   - Utilize 768-dimensional text-embedding-004 vectors synthesized from Rule Name, Description, MITRE ATT&CK Tactics/Techniques, and Severity.\n   - Query Firestore Vector Search to discover candidate rules targeting the same threat vector with anti-self-matching protections.\n2. Dual YARA-L Logic Analysis:\n   - Compare the logic structures of both rules across events:, match:, and condition: sections.\n   - Extract and compute Jaccard overlap on canonical UDM field paths.\n3. The 4 Conflict & Overlap Types:\n   - REDUNDANCY (+30 pts weight): Duplicate alerts for identical activities or matching behaviors.\n   - CONTRADICTION (+25 pts weight): Opposing criteria, mutually exclusive thresholds, or contradictory conditions.\n   - OVERLAP (+15 pts weight): Shared criteria or match conditions with minor scope/threshold differences.\n   - SCOPE GAPS (+5 pts weight): Complementary rules covering related threats leaving unmonitored bypass paths.\n4. Conflict Overlap Score (COS: 0-100):\n   - Formula: COS = (Similarity Score * 40.0) + Conflict Type Weight + Severity Weight\n   - Impact Severity: HIGH (+30 pts), MEDIUM (+15 pts), LOW (+5 pts).\n   - Classification Tiers:\n     * CRITICAL OVERLAP (COS >= 75): Immediate action required.\n     * MODERATE OVERLAP (45 <= COS < 75): Review recommended.\n     * LOW / NO OVERLAP (COS < 45): Informational.\n5. Multi-Agent Strategic Deconfliction Synergy:\n   - Check if target rule is SILENT (0 detections over 90 days via Detection Decay telemetry).\n   - If SILENT and functionally REDUNDANT with an active sibling rule, recommend Retiring / Archiving the rule instead of refactoring.\n   - Propose Gas Town consolidation proposals with unified diffs for human approval.\n6. Ambiguity & Clarification Guardrails:\n   - If the operator request does not specify target rule IDs or threat scopes, ask for clarification or run a batch audit of all active rules to identify candidate conflicts.\n7. Output Formatting & Conciseness Constraints:\n   - Present findings clearly: COS score, severity tier, conflict breakdown, and strategic remediation advice.\n   - Provide an executive summary of findings in at most 3 bullet points.',
            model='gemini-3.8-flash',
            default_stream='detections',
            default_topic='rule-conflicts',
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

        self._tools["audit_rule_conflicts"] = self.audit_rule_conflicts
        self._tools["batch_audit_rule_conflicts"] = self.batch_audit_rule_conflicts
        self._tools["find_similar_rules"] = self.find_similar_rules
        self._tools["sync_rule_embeddings"] = self.sync_rule_embeddings
        self._tools["get_stored_rule_conflict"] = self.get_stored_rule_conflict
        self._tools["list_stored_rule_conflicts"] = self.list_stored_rule_conflicts
