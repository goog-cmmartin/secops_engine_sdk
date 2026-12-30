"""Tools for the Rule Conflict & Overlap Agent agent.

Subclassed by the generated agent (agents/generated/rule_conflict_agent.py), which registers
these methods as tools. Edit tool behaviour here; the generator only writes wiring.
"""

from typing import Any, Dict
from datetime import datetime, timezone
from secops_engine_sdk.agents.core.base_adk_agent import BaseSecOpsAdkAgent


class RuleConflictAgentTools(BaseSecOpsAdkAgent):
    """Agent-specific tools for Rule Conflict & Overlap Agent."""

    def audit_rule_conflicts(
        self,
        rule_id: str,
        limit: int = 6,
    ) -> Dict[str, Any]:
        """Audits detection rule for semantic overlaps, contradictions, redundancies, and computes COS (0-100).

        Args:
            rule_id: Target rule ID (e.g. 'ru_6cb5b1fe-45a7-47b2-bd74-323e20ec4e31') or resource name.
            limit: Maximum candidate similar rules to evaluate (default: 6).
        """
        if not self.engine:
            return {"status": "ERROR", "message": "SecOpsEngine not configured"}

        report = self.engine.audit_rule_conflicts(rule_id=rule_id, limit=limit)

        self.executed_tool_calls.append({
            "agent": self.handle,
            "tool": "audit_rule_conflicts",
            "capability_id": "rule.conflict.audit",
            "arguments": {"rule_id": rule_id, "limit": limit},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

        widget = {
            "type": "rule_conflict_card",
            "title": f"Rule Conflict Audit: {report.rule_name}",
            "rule_id": report.rule_id,
            "rule_name": report.rule_name,
            "highest_cos": report.highest_cos,
            "severity_tier": report.severity_tier,
            "is_live": report.is_live,
            "is_silent": report.is_silent,
            "strategic_recommendation": report.strategic_recommendation,
            "conflicts": [c.to_dict() for c in report.conflicts],
        }
        self.last_widget = widget

        return {
            "status": "SUCCESS",
            "rule_id": report.rule_id,
            "rule_name": report.rule_name,
            "highest_cos": report.highest_cos,
            "severity_tier": report.severity_tier,
            "is_live": report.is_live,
            "is_silent": report.is_silent,
            "strategic_recommendation": report.strategic_recommendation,
            "conflicts": [c.to_dict() for c in report.conflicts],
            "widget": widget,
        }

    def batch_audit_rule_conflicts(
        self,
        limit: int = 50,
        batch_size: int = 10,
        min_cos: float = 45.0,
    ) -> Dict[str, Any]:
        """Runs batch rule conflict and overlap discovery across tenant rules.

        Args:
            limit: Maximum active rules to scan (default: 50).
            batch_size: Batch size for chunked evaluation (default: 10).
            min_cos: Minimum COS score to flag in summary (default: 45.0).
        """
        if not self.engine:
            return {"status": "ERROR", "message": "SecOpsEngine not configured"}

        report = self.engine.batch_audit_rule_conflicts(limit=limit, batch_size=batch_size, min_cos=min_cos)

        self.executed_tool_calls.append({
            "agent": self.handle,
            "tool": "batch_audit_rule_conflicts",
            "capability_id": "rule.conflict.batch_audit",
            "arguments": {"limit": limit, "batch_size": batch_size, "min_cos": min_cos},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

        widget = {
            "type": "rule_conflict_batch_card",
            "title": "Tenant Detection Rule Conflict Audit",
            "total_rules_scanned": report.total_rules_scanned,
            "total_pairs_evaluated": report.total_pairs_evaluated,
            "conflict_counts": report.conflict_counts,
            "severity_counts": report.severity_counts,
            "highest_cos_rules": [r.to_dict() for r in report.highest_cos_rules],
        }
        self.last_widget = widget

        return {
            "status": "SUCCESS",
            "total_rules_scanned": report.total_rules_scanned,
            "total_pairs_evaluated": report.total_pairs_evaluated,
            "conflict_counts": report.conflict_counts,
            "severity_counts": report.severity_counts,
            "highest_cos_rules": [r.to_dict() for r in report.highest_cos_rules],
            "widget": widget,
        }

    def find_similar_rules(self, rule_id: str, limit: int = 6) -> Dict[str, Any]:
        """Finds candidate overlapping or conflicting rules via vector similarity search.

        Args:
            rule_id: Target rule ID or resource name.
            limit: Maximum candidate rules to return (default: 6).
        """
        if not self.engine:
            return {"status": "ERROR", "message": "SecOpsEngine not configured"}
        results = self.engine.find_similar_rules(rule_id=rule_id, limit=limit)
        return {"status": "SUCCESS", "count": len(results), "rules": results}

    def sync_rule_embeddings(self, batch_size: int = 50, force: bool = False) -> Dict[str, Any]:
        """Batch computes and synchronizes vector embeddings for all active tenant rules.

        Args:
            batch_size: Batch chunk size (default: 50).
            force: Whether to force refresh existing embeddings.
        """
        if not self.engine:
            return {"status": "ERROR", "message": "SecOpsEngine not configured"}
        res = self.engine.sync_rule_embeddings(batch_size=batch_size, force_refresh=force)
        return {"status": "SUCCESS", **res}

    def get_stored_rule_conflict(self, rule_id: str) -> Dict[str, Any]:
        """Retrieves a previously stored conflict audit record from Evidence Fabric."""
        if not self.evidence_store:
            return {"status": "ERROR", "message": "EvidenceFabricStore not configured"}
        doc = self.evidence_store.get_rule_conflict(rule_id)
        if not doc:
            return {"status": "NOT_FOUND", "message": f"No conflict audit record found for rule {rule_id}"}
        return {"status": "SUCCESS", "report": doc}

    def list_stored_rule_conflicts(self, min_cos: float = 0.0, limit: int = 50) -> Dict[str, Any]:
        """Lists historical rule conflict audit records from Evidence Fabric."""
        if not self.evidence_store:
            return {"status": "ERROR", "message": "EvidenceFabricStore not configured"}
        records = self.evidence_store.list_rule_conflicts(min_cos=min_cos, limit=limit)
        return {"status": "SUCCESS", "count": len(records), "records": records}
