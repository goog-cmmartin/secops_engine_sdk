"""Tools for the Timestamp Integrity Agent agent.

Subclassed by the generated agent (agents/generated/timestamp_integrity.py), which registers
these methods as tools. Edit tool behaviour here; the generator only writes wiring.
"""

from typing import Any, Dict
from datetime import datetime, timezone
from secops_engine_sdk.agents.core.base_adk_agent import BaseSecOpsAdkAgent


class TimestampIntegrityTools(BaseSecOpsAdkAgent):
    """Agent-specific tools for Timestamp Integrity Agent."""

    def audit_timestamp_integrity(
        self,
        days: int = 7,
        clear_cache: bool = True,
    ) -> Dict[str, Any]:
        """Audits telemetry timestamp deltas, clock skews, and pipeline latency.

        Args:
            days: Telemetry lookback window in days (default: 7).
            clear_cache: Whether to bypass cache for live telemetry freshness.
        """
        if not self.engine:
            return {"status": "ERROR", "message": "SecOpsEngine not configured"}

        report = self.engine.audit_timestamp_integrity(
            days=days,
            clear_cache=clear_cache,
        )

        self.executed_tool_calls.append({
            "agent": self.handle,
            "tool": "audit_timestamp_integrity",
            "capability_id": "feed.timestamp_integrity_audit",
            "arguments": {"days": days, "clear_cache": clear_cache},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

        widget = {
            "type": "timestamp_integrity_card",
            "title": "Ingestion Timestamp Integrity & Latency Audit",
            "days": report.days,
            "summary": {
                "total_log_types": report.total_log_types_audited,
                "healthy_count": report.healthy_count,
                "new_anomalies_count": report.new_anomalies_count,
                "previously_known_count": report.previously_known_count,
                "resolved_count": report.resolved_count,
                "total_skewed_events": report.total_skewed_events,
                "total_delayed_events": report.total_delayed_events,
            },
            "comparative_findings": report.comparative_findings,
            "top_delayed": [lt.to_dict() for lt in report.top_delayed_log_types[:5]],
            "top_skewed": [lt.to_dict() for lt in report.top_skewed_log_types[:5]],
            "narrative": report.narrative,
        }
        tracking = None
        if self.evidence_store:
            skewed_events = report.total_skewed_events
            new_anomalies = report.new_anomalies_count
            todo_id = "todo_timestamp_integrity_active"
            if skewed_events > 0 or new_anomalies > 0:
                task = {
                    "todo_id": todo_id,
                    "title": f"Investigate {skewed_events:,} Future Logs & {new_anomalies} Telemetry Anomalies",
                    "target_agent": "@timestamp-integrity-agent",
                    "target_resource_id": "telemetry",
                    "action_type": "telemetry_remediation",
                    "stream": "ingestion",
                    "topic": "timestamp-integrity",
                    "priority": "HIGH" if skewed_events > 0 else "MEDIUM",
                    "status": "PENDING",
                    "action_prompt": "@timestamp-integrity-agent audit",
                    "rationale": f"Timestamp integrity audit identified {skewed_events:,} clock-skewed events (Δt < 0) and {new_anomalies} new telemetry delay anomalies.",
                }
                upserted_task, is_new = self.evidence_store.upsert_todo(todo_id, task)
                tracking = {
                    "todo_id": todo_id,
                    "is_new": is_new,
                    "sighting_count": upserted_task.get("sighting_count", 1),
                    "priority": upserted_task.get("priority", "MEDIUM"),
                    "status": upserted_task.get("status", "PENDING"),
                }
            elif skewed_events == 0 and new_anomalies == 0:
                resolved = self.evidence_store.resolve_todo(
                    todo_id,
                    reason="Timestamp integrity audit confirmed 0 clock-skewed events and 0 latency anomalies."
                )
                if resolved:
                    tracking = {
                        "todo_id": todo_id,
                        "status": "RESOLVED",
                        "auto_resolved": True,
                    }

        self.last_tracking = tracking
        widget["tracking"] = tracking
        self.last_widget = widget

        return {
            "status": "SUCCESS",
            "timestamp": report.timestamp,
            "days": report.days,
            "summary": {
                "total_log_types": report.total_log_types_audited,
                "healthy_count": report.healthy_count,
                "new_anomalies_count": report.new_anomalies_count,
                "previously_known_count": report.previously_known_count,
                "resolved_count": report.resolved_count,
                "total_skewed_events": report.total_skewed_events,
                "total_delayed_events": report.total_delayed_events,
            },
            "comparative_findings": report.comparative_findings,
            "log_types": [lt.to_dict() for lt in report.log_types],
            "top_delayed_log_types": [lt.to_dict() for lt in report.top_delayed_log_types],
            "top_skewed_log_types": [lt.to_dict() for lt in report.top_skewed_log_types],
            "narrative": report.narrative,
            "widget": widget,
            "tracking": tracking,
        }

    def get_timestamp_integrity_report(self) -> Dict[str, Any]:
        """Retrieves the latest stored timestamp integrity baseline from Evidence Fabric."""
        if not self.evidence_store:
            return {"status": "ERROR", "message": "EvidenceFabricStore not configured"}
        doc = self.evidence_store.get_latest_timestamp_integrity()
        if not doc:
            return {"status": "NOT_FOUND", "message": "No baseline timestamp integrity report found"}
        return {"status": "SUCCESS", "report": doc}

    def list_timestamp_integrity_history(self, limit: int = 50) -> Dict[str, Any]:
        """Lists historical timestamp integrity snapshots from Evidence Fabric."""
        if not self.evidence_store:
            return {"status": "ERROR", "message": "EvidenceFabricStore not configured"}
        history = self.evidence_store.list_timestamp_integrity_history(limit=limit)
        return {"status": "SUCCESS", "count": len(history), "history": history}
