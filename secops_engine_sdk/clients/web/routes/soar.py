"""Web console API: SOAR playbook audits."""

import asyncio
from typing import Any, Dict, Optional

from fastapi import HTTPException, Query


from secops_engine_sdk.agents.runtime import (
    DisconnectedSecOpsAdapter as _DisconnectedSecOpsAdapter,  # noqa: F401 - used by tests
    )
from fastapi import APIRouter
from secops_engine_sdk.clients.web.deps import RuntimeDep

router = APIRouter()


@router.get("/api/playbooks/audit")
async def audit_playbooks_get_disallowed() -> Dict[str, Any]:
    """Blocks state-mutating playbook audit execution over cookie-authenticated GET."""
    raise HTTPException(status_code=405, detail="Method Not Allowed; use POST /api/playbooks/audit.")


@router.post("/api/playbooks/audit")
async def audit_playbooks(rt: RuntimeDep, 
    workflow_identifier: Optional[str] = Query(None),
    category: Optional[str] = Query(None),
    lookback_days: int = Query(30),
    limit: int = Query(20),
) -> Dict[str, Any]:
    """Audits SOAR playbooks for 100-pt static resilience, 30-day telemetry, and decay."""
    agent = rt.fleet.get("@playbook-decay-agent")
    if hasattr(agent, "audit_playbook_decay"):
        res = await asyncio.to_thread(
            agent.audit_playbook_decay,
            workflow_identifier=workflow_identifier,
            category=category,
            lookback_days=lookback_days,
            limit=limit,
        )
        widget = res.get("widget")
        summary = res.get("summary", {})
        rt.chat_store.add_message(
            stream="soar",
            topic="playbook-health",
            sender_handle="@playbook-decay-agent",
            sender_type="agent",
            content=(
                f"⚡ **SOAR Playbook Resilience & Decay Audit**\n\n"
                f"- **Audited Playbooks**: `{summary.get('total_audited', 0)}`\n"
                f"- **Catalog Avg Score**: `{summary.get('average_resilience_score', 0)}/100`\n"
                f"- **Degraded Count**: `{summary.get('degraded_playbooks_count', 0)}`\n"
                f"- **Telemetry Window**: `{lookback_days} days`\n"
            ),
            widget=widget,
        )
        return res
    return {"status": "ERROR", "message": "@playbook-decay-agent not active"}


@router.get("/api/playbooks")
async def list_playbooks(rt: RuntimeDep, limit: int = Query(100)) -> Dict[str, Any]:
    """Lists recent audited playbooks from Evidence Fabric."""
    agent = rt.fleet.get("@playbook-decay-agent")
    if hasattr(agent, "list_playbook_reports"):
        return agent.list_playbook_reports(limit=limit)
    return {"status": "ERROR", "message": "@playbook-decay-agent not active"}


@router.get("/api/playbooks/{workflow_identifier}")
async def get_playbook_audit(rt: RuntimeDep, workflow_identifier: str) -> Dict[str, Any]:
    """Retrieves audit report for a specific playbook UUID."""
    agent = rt.fleet.get("@playbook-decay-agent")
    if hasattr(agent, "get_playbook_decay_report"):
        res = agent.get_playbook_decay_report(workflow_identifier)
        if res.get("status") == "SUCCESS":
            return res
    # Fallback to on-demand audit if not cached in store
    if hasattr(agent, "audit_playbook_decay"):
        return agent.audit_playbook_decay(workflow_identifier=workflow_identifier)
    return {"status": "ERROR", "message": "@playbook-decay-agent not active"}
