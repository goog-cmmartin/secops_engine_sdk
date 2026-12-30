"""Web console API: Chronicle IAM bindings, custom roles, and identity audits."""

from dataclasses import asdict
from typing import Any, Dict, List, Optional

from fastapi import Query


from secops_engine_sdk.agents.runtime import (
    DisconnectedSecOpsAdapter as _DisconnectedSecOpsAdapter,  # noqa: F401 - used by tests
    )
from fastapi import APIRouter
from secops_engine_sdk.clients.web.deps import RuntimeDep

router = APIRouter()


# --- Identity & IAM Governance Endpoints ---

@router.get("/api/iam/bindings")
async def get_iam_bindings(rt: RuntimeDep, project_id: Optional[str] = Query(None)) -> Dict[str, Any]:
    """Returns project IAM policy bindings for default and custom Chronicle roles."""
    agent = rt.fleet.get("@identity-governor")
    if hasattr(agent, "audit_chronicle_iam_bindings"):
        return agent.audit_chronicle_iam_bindings(project_id=project_id)
    bindings = rt.engine.get_chronicle_iam_bindings(project_id=project_id)
    return {"status": "SUCCESS", "bindings": [asdict(b) for b in bindings]}


@router.get("/api/iam/custom-roles")
async def get_iam_custom_roles(rt: RuntimeDep, project_id: Optional[str] = Query(None)) -> Dict[str, Any]:
    """Returns custom GCP IAM roles within the project granting chronicle.* permissions."""
    agent = rt.fleet.get("@identity-governor")
    if hasattr(agent, "query_chronicle_custom_roles"):
        return agent.query_chronicle_custom_roles(project_id=project_id)
    roles = rt.engine.get_chronicle_custom_roles(project_id=project_id)
    return {"status": "SUCCESS", "custom_roles": [asdict(r) for r in roles]}


@router.get("/api/iam/audits")
async def list_iam_audits(rt: RuntimeDep, limit: int = Query(20)) -> List[Dict[str, Any]]:
    """Returns historical IAM audit snapshots from the Evidence Fabric."""
    return rt.evidence_store.list_iam_audits(limit=limit)


@router.post("/api/iam/audits/run")
async def run_iam_audit(rt: RuntimeDep, project_id: Optional[str] = Query(None)) -> Dict[str, Any]:
    """Runs a complete live IAM audit snapshot, persists it to Evidence Fabric, and detects privilege drift."""
    agent = rt.fleet.get("@identity-governor")
    if hasattr(agent, "run_identity_drift_audit"):
        res = agent.run_identity_drift_audit(project_id=project_id)
        widget = res.get("widget")
        drift = res.get("drift", {})
        status_emoji = "⚠️" if drift.get("has_drift") else "✅"
        rt.chat_store.add_message(
            stream="identity",
            topic="access-audits",
            sender_handle="@identity-governor",
            sender_type="agent",
            content=(
                f"{status_emoji} **Identity Governance Audit Completed**\n\n"
                f"- **Project**: `{res.get('project_id')}`\n"
                f"- **Privileged Users**: {res.get('total_users')}\n"
                f"- **Groups**: {res.get('total_groups')}\n"
                f"- **Workforce Pools**: {res.get('total_workforce_pools')}\n"
                f"- **Custom Roles**: {res.get('custom_roles_count')}\n"
                f"- **Privilege Drift**: {drift.get('summary', 'Clean')}\n"
            ),
            widget=widget,
        )
        return res
    return {"status": "ERROR", "message": "@identity-governor agent not active"}
