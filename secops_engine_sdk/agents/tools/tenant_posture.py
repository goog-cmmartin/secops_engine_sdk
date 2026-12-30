"""Tools for the Tenant Posture & Configuration Governor agent.

Subclassed by the generated agent (agents/generated/tenant_posture.py), which registers
these methods as tools. Edit tool behaviour here; the generator only writes wiring.
"""

from typing import Any, Dict, List, Optional
from datetime import datetime, timezone
import logging
from secops_engine_sdk.agents.core.evidence_store import compute_tenant_subsystem_hashes, diff_tenant_baselines
from secops_engine_sdk.agents.core.base_adk_agent import BaseSecOpsAdkAgent


class TenantPostureTools(BaseSecOpsAdkAgent):
    """Agent-specific tools for Tenant Posture & Configuration Governor."""

    def audit_tenant_posture(
        self,
        snapshot: bool = True,
        tag: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Audits complete tenant configuration posture across SIEM, SOAR, RBAC, and SOC topography.

        Args:
            snapshot: If True, persists snapshot into the Evidence Fabric as a baseline.
            tag: Optional human-readable tag or change ticket ID (e.g. 'CHG-10492', 'Gold-Standard').
        """
        if not self.engine:
            return {"status": "ERROR", "message": "SecOpsEngine not configured"}

        # 1. Fetch live tenant settings report via composed workflow
        report = self.engine.audit_tenant_posture()
        tenant_id = report.get("tenant_id", "default")
        timestamp = report.get("timestamp") or datetime.now(timezone.utc).isoformat()

        # 2. Compute deterministic subsystem and overall hashes
        hashes = compute_tenant_subsystem_hashes(report)
        report["fingerprint"] = hashes.get("overall_fingerprint")
        report["subsystem_hashes"] = hashes
        if tag:
            report["tag"] = tag

        # 3. Retrieve prior baseline to compute drift
        prior_baseline = None
        if self.evidence_store:
            prior_baseline = self.evidence_store.get_latest_tenant_baseline(tenant_id=tenant_id)

        drift = diff_tenant_baselines(prior_baseline, report)

        snapshot_id = None
        if snapshot and self.evidence_store:
            report["snapshot_id"] = f"baseline_{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S_%f')}"
            snapshot_id = self.evidence_store.save_tenant_baseline(report)
            report["snapshot_id"] = snapshot_id

        # 4. If critical drift is detected, record a remediation todo
        if drift.get("critical_changes_count", 0) > 0 and self.evidence_store:
            try:
                self.evidence_store.add_todo(
                    assigned_to="@tenant-posture-agent",
                    title=f"Remediate Critical Tenant Drift: {drift.get('summary', '')[:80]}",
                    description=f"Automated posture audit detected {drift.get('critical_changes_count')} CRITICAL change(s). Baseline: {snapshot_id or 'current'}.",
                    stream="governance",
                    topic="tenant-posture",
                    severity="CRITICAL",
                )
            except Exception as e:
                logging.getLogger("TenantPostureAgent").warning(f"Could not add remediation todo: {e}")

        widget = {
            "type": "tenant_drift_card",
            "snapshot_id": snapshot_id or "live_audit",
            "tenant_id": tenant_id,
            "has_drift": drift.get("has_drift", False),
            "drift_status": drift.get("status"),
            "drift_summary": drift.get("summary"),
            "drift_count": drift.get("drift_count", 0),
            "critical_changes_count": drift.get("critical_changes_count", 0),
            "high_changes_count": drift.get("high_changes_count", 0),
            "medium_changes_count": drift.get("medium_changes_count", 0),
            "low_changes_count": drift.get("low_changes_count", 0),
            "subsystems_drifted": drift.get("subsystems_drifted", []),
            "changes": drift.get("changes", []),
            "current_fingerprint": report.get("fingerprint"),
            "prior_snapshot_id": drift.get("prior_snapshot_id"),
            "prior_timestamp": drift.get("prior_timestamp"),
            "timestamp": timestamp,
            "tag": tag,
        }
        self.last_widget = widget

        self.executed_tool_calls.append({
            "agent": self.handle,
            "tool": "audit_tenant_posture",
            "capability_id": "tenant.posture.audit",
            "arguments": {"snapshot": snapshot, "tag": tag},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

        return {
            "status": "SUCCESS",
            "tenant_id": tenant_id,
            "snapshot_id": snapshot_id,
            "fingerprint": report.get("fingerprint"),
            "drift": drift,
            "widget": widget,
        }

    def snapshot_tenant_baseline(
        self,
        tag: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Snapshots current tenant settings and archives as a baseline in Evidence Fabric.

        Args:
            tag: Optional human-readable tag or change ticket ID (e.g. 'CHG-10492', 'Gold-Standard').
        """
        return self.audit_tenant_posture(snapshot=True, tag=tag)

    def detect_configuration_drift(
        self,
        baseline_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Compares current live tenant settings against a specific or latest baseline.

        Args:
            baseline_id: Optional baseline snapshot ID to compare against. If None, compares against the latest.
        """
        if not self.engine:
            return {"status": "ERROR", "message": "SecOpsEngine not configured"}

        report = self.engine.audit_tenant_posture()
        tenant_id = report.get("tenant_id", "default")
        hashes = compute_tenant_subsystem_hashes(report)
        report["fingerprint"] = hashes.get("overall_fingerprint")
        report["subsystem_hashes"] = hashes

        prior = None
        if self.evidence_store:
            if baseline_id:
                for b in self.evidence_store.list_tenant_baselines(limit=50):
                    if b.get("snapshot_id") == baseline_id or b.get("baseline_id") == baseline_id:
                        prior = b
                        break
            if not prior:
                prior = self.evidence_store.get_latest_tenant_baseline(tenant_id=tenant_id)

        drift = diff_tenant_baselines(prior, report)

        widget = {
            "type": "tenant_drift_card",
            "snapshot_id": "live_drift_check",
            "tenant_id": tenant_id,
            "has_drift": drift.get("has_drift", False),
            "drift_status": drift.get("status"),
            "drift_summary": drift.get("summary"),
            "drift_count": drift.get("drift_count", 0),
            "critical_changes_count": drift.get("critical_changes_count", 0),
            "high_changes_count": drift.get("high_changes_count", 0),
            "medium_changes_count": drift.get("medium_changes_count", 0),
            "low_changes_count": drift.get("low_changes_count", 0),
            "subsystems_drifted": drift.get("subsystems_drifted", []),
            "changes": drift.get("changes", []),
            "current_fingerprint": report.get("fingerprint"),
            "prior_snapshot_id": drift.get("prior_snapshot_id"),
            "prior_timestamp": drift.get("prior_timestamp"),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        self.last_widget = widget

        self.executed_tool_calls.append({
            "agent": self.handle,
            "tool": "detect_configuration_drift",
            "capability_id": "tenant.posture.audit",
            "arguments": {"baseline_id": baseline_id},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

        return {
            "status": "SUCCESS",
            "tenant_id": tenant_id,
            "drift": drift,
            "widget": widget,
        }

    def query_settings_slice(
        self,
        section: str,
    ) -> Dict[str, Any]:
        """Queries a specific subsystem slice of tenant configuration.

        Args:
            section: Subsystem section name: 'instance', 'gemini_ai', 'ueba_risk', 'governance', 'soar_settings', or 'topography'.
        """
        if not self.engine:
            return {"status": "ERROR", "message": "SecOpsEngine not configured"}

        report = self.engine.audit_tenant_posture()
        normalized_sec = section.strip().lower()
        
        valid_sections = ["instance", "gemini_ai", "ueba_risk", "governance", "soar_settings", "topography"]
        if normalized_sec not in valid_sections:
            return {
                "status": "ERROR",
                "message": f"Invalid section '{section}'. Must be one of: {', '.join(valid_sections)}",
            }

        slice_data = report.get(normalized_sec, {})

        self.executed_tool_calls.append({
            "agent": self.handle,
            "tool": "query_settings_slice",
            "capability_id": f"siem.{normalized_sec}.get" if normalized_sec in ("instance", "gemini_ai", "ueba_risk") else f"soar.{normalized_sec}.get",
            "arguments": {"section": section},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

        return {
            "status": "SUCCESS",
            "section": normalized_sec,
            "data": slice_data,
        }

    def list_historical_baselines(
        self,
        limit: int = 10,
    ) -> List[Dict[str, Any]]:
        """Lists historical tenant baseline snapshots stored in Evidence Fabric.

        Args:
            limit: Maximum baselines to return (default 10).
        """
        if not self.evidence_store:
            return []

        baselines = self.evidence_store.list_tenant_baselines(limit=limit)
        results = []
        for b in baselines:
            results.append({
                "snapshot_id": b.get("snapshot_id") or b.get("baseline_id"),
                "tenant_id": b.get("tenant_id"),
                "timestamp": b.get("timestamp") or str(b.get("created_at")),
                "fingerprint": b.get("fingerprint"),
                "tag": b.get("tag"),
            })

        self.executed_tool_calls.append({
            "agent": self.handle,
            "tool": "list_historical_baselines",
            "capability_id": "tenant.posture.audit",
            "arguments": {"limit": limit},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

        return results
