"""Tools for the SOAR Playbook Inventory & Decay Agent agent.

Subclassed by the generated agent (agents/generated/playbook_decay.py), which registers
these methods as tools. Edit tool behaviour here; the generator only writes wiring.
"""

from typing import Any, Dict, Optional
from datetime import datetime, timezone
from secops_engine_sdk.agents.core.base_adk_agent import BaseSecOpsAdkAgent


class PlaybookDecayTools(BaseSecOpsAdkAgent):
    """Agent-specific tools for SOAR Playbook Inventory & Decay Agent."""

    def audit_playbook_decay(
        self,
        workflow_identifier: Optional[str] = None,
        category: Optional[str] = None,
        lookback_days: int = 30,
        generate_brief: bool = True,
        persist: bool = True,
        limit: int = 20,
    ) -> Dict[str, Any]:
        """Audits SOAR playbooks and modular nested blocks for 100-pt static resilience, 30-day telemetry, and decay.

        Args:
            workflow_identifier: Optional specific playbook UUID to audit.
            category: Optional category filter.
            lookback_days: Chronicle telemetry evaluation window in days (default: 30).
            generate_brief: Whether to synthesize the GenAI 4-part architectural brief.
            persist: Whether to persist reports to Evidence Fabric Firestore soar_playbooks.
            limit: Maximum playbooks to audit when scanning catalog (default: 20).
        """
        if not self.engine:
            return {"status": "ERROR", "message": "SecOpsEngine not configured"}

        report = self.engine.audit_playbook_decay(
            workflow_identifier=workflow_identifier,
            category=category,
            lookback_days=lookback_days,
            generate_brief=generate_brief,
            persist=persist,
            limit=limit,
        )

        self.executed_tool_calls.append({
            "agent": self.handle,
            "tool": "audit_playbook_decay",
            "capability_id": "playbook.decay_audit",
            "arguments": {
                "workflow_identifier": workflow_identifier,
                "category": category,
                "lookback_days": lookback_days,
            },
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

        return {
            "status": "SUCCESS",
            "summary": report.get("summary", {}),
            "playbooks": report.get("playbooks", []),
            "widget": {
                "type": "playbook_health_card",
                "title": "SOAR Playbook Resilience & Decay Report",
                "summary": report.get("summary", {}),
                "playbooks": report.get("playbooks", []),
            },
        }

    def get_playbook_decay_report(self, workflow_identifier: str) -> Dict[str, Any]:
        """Retrieves a persistent playbook analysis report from Evidence Fabric."""
        if not self.evidence_store:
            return {"status": "ERROR", "message": "EvidenceFabricStore not configured"}
        doc = self.evidence_store.get_playbook_analysis(workflow_identifier)
        if not doc:
            return {"status": "NOT_FOUND", "message": f"No audit report found for playbook {workflow_identifier}"}
        return {"status": "SUCCESS", "report": doc}

    def list_playbook_reports(self, limit: int = 100) -> Dict[str, Any]:
        """Lists recent playbook decay reports from Evidence Fabric."""
        if not self.evidence_store:
            return {"status": "ERROR", "message": "EvidenceFabricStore not configured"}
        reports = self.evidence_store.list_playbook_analyses(limit=limit)
        return {"status": "SUCCESS", "count": len(reports), "reports": reports}
