"""Tools for the YARA-L Optimizer agent.

Subclassed by the generated agent (agents/generated/yaral_optimizer.py), which registers
these methods as tools. Edit tool behaviour here; the generator only writes wiring.
"""

import difflib
from datetime import datetime, timezone
from secops_engine_sdk.agents.core.proposal_manager import PreflightProof
from secops_engine_sdk.agents.core.base_adk_agent import BaseSecOpsAdkAgent


class YaralOptimizerTools(BaseSecOpsAdkAgent):
    """Agent-specific tools for YARA-L Optimizer."""

    def submit_rule_proposal(
        self,
        title: str,
        target_resource_id: str,
        rationale: str,
        proposed_diff: str,
        optimized_rule_text: str,
    ) -> dict:
        """Submits a formal Human-In-The-Loop change proposal to Gas Town .proposals/ and links it to Evidence Fabric.

        Args:
            title: Title describing the optimization (e.g. 'Optimize Match Clause for ru_123').
            target_resource_id: The rule ID being optimized (e.g. 'ru_6cb096c8-2270-4d03-860b-3c3db443a7e4').
            rationale: Explanation of performance improvements (e.g. 'Partitioned on $target_ip, window narrowed to 5m').
            proposed_diff: The unified diff showing the exact changes.
            optimized_rule_text: The full refactored YARA-L rule text.
        """
        # 1. Run live preflight verification against Chronicle compiler
        preflight = PreflightProof(syntax_verified=False, compiler_diagnostics=[])
        if self.engine:
            try:
                val_res = self.engine.verify_rule(rule_text=optimized_rule_text)
                preflight.syntax_verified = bool(val_res.success)
                if val_res.diagnostics:
                    preflight.compiler_diagnostics = [
                        d.get("message") if isinstance(d, dict) else str(d)
                        for d in val_res.diagnostics
                    ]
                else:
                    preflight.compiler_diagnostics = ["Verified successfully by Chronicle YARA-L 2.0 compiler."]
            except Exception as v_err:
                preflight.compiler_diagnostics = [f"Compiler preflight check failed: {v_err}"]

        # 2. Always derive unified diff from live baseline rule text when engine is attached
        effective_diff = ""
        if self.engine:
            r_detail = self.engine.get_rule(target_resource_id, view="FULL")
            orig_text = getattr(r_detail, "rule_text", "") or getattr(r_detail, "text", "")
            if not orig_text or not str(orig_text).strip():
                raise ValueError(
                    f"Cannot submit proposal for '{target_resource_id}': baseline rule text is empty or unavailable."
                )
            diff_lines = list(difflib.unified_diff(
                orig_text.splitlines(keepends=True),
                optimized_rule_text.splitlines(keepends=True),
                fromfile=f"a/{target_resource_id}.yaral",
                tofile=f"b/{target_resource_id}.yaral",
            ))
            effective_diff = "".join(diff_lines)
            if not effective_diff.strip():
                raise ValueError(
                    f"Cannot submit proposal for '{target_resource_id}': optimized rule text is identical to current live rule."
                )
        else:
            effective_diff = proposed_diff

        # 3. Submit change proposal
        mutation_payload = {
            "rule_text": optimized_rule_text,
            "update_mask": "text",
        }
        proposal = self.submit_proposal(
            title=title,
            target_resource_id=target_resource_id,
            action_type="UPDATE_RULE_TEXT",
            rationale=rationale,
            proposed_diff=effective_diff or f"--- a/{target_resource_id}.yaral\n+++ b/{target_resource_id}.yaral\n@@ -1 +1 @@\n# Refactored rule text updated.",
            mutation_payload=mutation_payload,
            preflight=preflight,
            risk_level="MEDIUM",
        )

        self.executed_tool_calls.append({
            "agent": self.handle,
            "tool": "submit_rule_proposal",
            "capability_id": "rule.proposal.submit",
            "arguments": {
                "title": title,
                "target_resource_id": target_resource_id,
                "syntax_verified": str(preflight.syntax_verified),
                "proposal_id": proposal.id,
            },
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

        # 4. Update Evidence Fabric todos if open remediation task exists
        if self.evidence_store:
            try:
                todos = self.evidence_store.list_todos(status="PENDING")
                for td in todos:
                    if target_resource_id in td.get("title", "") or target_resource_id in td.get("description", "") or target_resource_id in td.get("target_resource_id", ""):
                        tid = td.get("todo_id") or td.get("id")
                        if tid:
                            self.evidence_store.update_todo_status(
                                todo_id=tid,
                                status="RESOLVED",
                                proposal_id=proposal.id,
                                resolution=f"Addressed by proposal {proposal.id}: {title}",
                            )
            except Exception:
                pass

        return {
            "status": "PROPOSAL_CREATED",
            "proposal_id": proposal.id,
            "title": proposal.title,
            "target_resource_id": target_resource_id,
            "syntax_verified": preflight.syntax_verified,
            "compiler_diagnostics": preflight.compiler_diagnostics,
            "message": f"Proposal {proposal.id} created successfully and awaiting human review in Gas Town .proposals/.",
        }
