"""Web console API: SOC issues (claim, heartbeat, release, decide, requeue, close) and workers."""

from typing import Any, Dict, List, Optional

from fastapi import HTTPException, Query, Request
from pydantic import BaseModel, Field

from secops_engine_sdk.agents.core.approval_policy import ApprovalPolicyError
from secops_engine_sdk.agents.core.work_queue import ATTENTION_STATUSES

from secops_engine_sdk.agents.runtime import (
    DisconnectedSecOpsAdapter as _DisconnectedSecOpsAdapter,  # noqa: F401 - used by tests
    )
from fastapi import APIRouter
from secops_engine_sdk.clients.web.deps import RuntimeDep
from secops_engine_sdk.clients.web.auth import (
    _resolve_session_operator,
)

router = APIRouter()


# --- SOC Operating System Work Queue & Durability Endpoints ---

class ClaimIssueRequest(BaseModel):
    agent_handle: str = Field(..., description="Worker agent handle claiming work (e.g. '@parser-doctor')")
    duration_seconds: int = Field(default=300, ge=10, le=3600, description="Lease duration in seconds")


class HeartbeatIssueRequest(BaseModel):
    agent_handle: str = Field(..., description="Lease holder agent handle")
    duration_seconds: int = Field(default=300, ge=10, le=3600)


class ReleaseIssueRequest(BaseModel):
    agent_handle: Optional[str] = Field(default=None, description="Lease holder agent handle")
    force: bool = Field(default=False, description="Force release regardless of ownership")


class RequeueIssueRequest(BaseModel):
    operator: str = Field(default="secops-operator", description="Operator returning the issue to the pool")
    guidance: str = Field(default="", max_length=2000, description="Notes for the next worker attempt")


class CloseIssueRequest(BaseModel):
    operator: str = Field(default="secops-operator", description="Operator closing the issue")
    reason: str = Field(..., min_length=5, max_length=2000, description="Why the issue is closed")


class DecideIssueRequest(BaseModel):
    decision: str = Field(..., description="Decision outcome: 'APPROVED' or 'REJECTED'")
    approver: str = Field(default="secops-operator", description="Identifier of the operator or authority")
    rationale: str = Field(default="", description="Operator rationale or notes")


@router.get("/api/soc/issues")
async def list_soc_issues(rt: RuntimeDep, 
    status: Optional[str] = Query(None, description="Filter by status (AVAILABLE, LEASED, VALIDATING, CLOSED, etc.)"),
    plane: Optional[str] = Query(None, description="Filter by operational plane (data, detection, automation, platform, governance, improvement, external)"),
    limit: int = Query(100, ge=1, le=500),
) -> List[Dict[str, Any]]:
    """Lists SOC work items from the operational coordination work queue."""
    issues = rt.work_queue.list_issues(status=status, plane=plane, limit=limit)
    return [i.to_dict() for i in issues]


@router.get("/api/soc/issues/{issue_id}")
async def get_soc_issue(rt: RuntimeDep, issue_id: str) -> Dict[str, Any]:
    """Retrieves a single SOC work item and its materialized Git ledger events."""
    issue = rt.work_queue.get_issue(issue_id)
    if not issue:
        raise HTTPException(status_code=404, detail=f"SOC Issue '{issue_id}' not found.")
    
    events = rt.issue_materializer.list_issue_events(issue_id)
    issue_dict = issue.to_dict()
    issue_dict["materialized_events"] = [e.to_dict() for e in events]
    issue_dict["resolution_markdown"] = rt.issue_materializer.read_resolution(issue_id)
    return issue_dict


@router.post("/api/soc/issues/{issue_id}/claim")
async def claim_soc_issue(rt: RuntimeDep, issue_id: str, body: ClaimIssueRequest) -> Dict[str, Any]:
    """Acquires a lease on a SOC work item for an autonomous worker."""
    lease = rt.work_queue.acquire_lease(
        issue_id=issue_id,
        agent_handle=body.agent_handle,
        duration_seconds=body.duration_seconds,
    )
    if not lease:
        raise HTTPException(status_code=409, detail=f"Issue '{issue_id}' could not be leased (already leased or closed).")
    
    rt.issue_materializer.materialize_claimed(
        issue_id=issue_id,
        agent_handle=body.agent_handle,
        lease=lease,
        commit=False,
    )
    return {"status": "LEASED", "lease": lease.to_dict()}


@router.post("/api/soc/issues/{issue_id}/heartbeat")
async def heartbeat_soc_issue(rt: RuntimeDep, issue_id: str, body: HeartbeatIssueRequest) -> Dict[str, Any]:
    """Renews an active lease without generating Git commit churn."""
    renewed = rt.work_queue.renew_lease(
        issue_id=issue_id,
        agent_handle=body.agent_handle,
        duration_seconds=body.duration_seconds,
    )
    if not renewed:
        raise HTTPException(status_code=400, detail="Failed to renew lease (lease expired or mismatched owner).")
    return {"status": "RENEWED"}


@router.post("/api/soc/issues/{issue_id}/release")
async def release_soc_issue(rt: RuntimeDep, issue_id: str, body: ReleaseIssueRequest) -> Dict[str, Any]:
    """Releases an active lease back to AVAILABLE pool."""
    released = rt.work_queue.release_lease(
        issue_id=issue_id,
        agent_handle=body.agent_handle,
        force=body.force,
    )
    if not released:
        raise HTTPException(status_code=400, detail="Failed to release lease.")
    return {"status": "RELEASED"}


@router.post("/api/soc/issues/{issue_id}/decide")
async def decide_soc_issue(rt: RuntimeDep, 
    issue_id: str,
    body: DecideIssueRequest,
    request: Request,
) -> Dict[str, Any]:
    """Records an approval or rejection decision across the durability boundary."""
    operator_actor = getattr(request.state, "operator_id", None) or _resolve_session_operator(request)
    issue = rt.work_queue.get_issue(issue_id)
    if not issue:
        raise HTTPException(status_code=404, detail=f"Issue '{issue_id}' not found.")

    try:
        ok = rt.lifecycle_manager.decide_issue(
            issue_id=issue_id,
            decision=body.decision.upper(),
            approver=operator_actor,
            rationale=body.rationale,
            commit=False,
        )
    except ApprovalPolicyError as policy_err:
        raise HTTPException(status_code=403, detail=policy_err.to_dict())
    if not ok:
        raise HTTPException(status_code=400, detail="Failed to record issue decision.")

    return {"status": "DECIDED", "decision": body.decision.upper(), "approver": operator_actor, "issue_id": issue_id}


@router.post("/api/soc/issues/{issue_id}/requeue")
async def requeue_soc_issue(rt: RuntimeDep, 
    issue_id: str,
    body: RequeueIssueRequest,
    request: Request,
) -> Dict[str, Any]:
    """Returns an escalated/blocked issue to the worker pool with a fresh retry budget."""
    operator_actor = getattr(request.state, "operator_id", None) or _resolve_session_operator(request)
    issue = rt.work_queue.get_issue(issue_id)
    if not issue:
        raise HTTPException(status_code=404, detail=f"Issue '{issue_id}' not found.")
    if issue.status not in ATTENTION_STATUSES:
        raise HTTPException(status_code=409, detail=f"Issue '{issue_id}' is {issue.status}; only issues needing attention can be requeued.")
    if not rt.lifecycle_manager.requeue_issue(issue_id, operator=operator_actor, guidance=body.guidance, commit=False):
        raise HTTPException(status_code=400, detail="Failed to requeue issue.")
    return {"status": "AVAILABLE", "operator": operator_actor, "issue_id": issue_id}


@router.post("/api/soc/issues/{issue_id}/close")
async def close_soc_issue(rt: RuntimeDep, 
    issue_id: str,
    body: CloseIssueRequest,
    request: Request,
) -> Dict[str, Any]:
    """Closes an issue an operator resolved or dismissed outside the fleet."""
    operator_actor = getattr(request.state, "operator_id", None) or _resolve_session_operator(request)
    issue = rt.work_queue.get_issue(issue_id)
    if not issue:
        raise HTTPException(status_code=404, detail=f"Issue '{issue_id}' not found.")
    if not rt.lifecycle_manager.close_issue_manually(issue_id, operator=operator_actor, reason=body.reason, commit=False):
        raise HTTPException(status_code=409, detail=f"Issue '{issue_id}' is already closed.")
    return {"status": "CLOSED", "operator": operator_actor, "issue_id": issue_id}


@router.get("/api/soc/workers")
async def list_soc_workers(rt: RuntimeDep, active_only: bool = Query(False)) -> List[Dict[str, Any]]:
    """Lists all registered workers with their capability profiles."""
    workers = rt.work_queue.list_workers(active_only=active_only)
    return [w.to_dict() for w in workers]


@router.get("/api/soc/workers/{agent_handle}")
async def get_soc_worker(rt: RuntimeDep, agent_handle: str) -> Dict[str, Any]:
    """Retrieves worker capability profile."""
    worker = rt.work_queue.get_worker(agent_handle)
    if not worker:
        raise HTTPException(status_code=404, detail=f"Worker '{agent_handle}' not found.")
    return worker.to_dict()
