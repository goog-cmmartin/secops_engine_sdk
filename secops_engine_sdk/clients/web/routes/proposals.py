"""Web console API: Gas Town change proposals: list, inspect, approve, reject, abandon, mark applied."""

from dataclasses import asdict
from typing import Any, Dict, List, Optional

from fastapi import HTTPException, Query, Request
from pydantic import BaseModel, Field

from secops_engine_sdk.agents.core.approval_policy import ApprovalPolicyError
from secops_engine_sdk.agents.core.target_baseline import StaleTargetError
from secops_engine_sdk.agents.core.proposal_manager import (
    APPLIED_NOT_RECORDED,
    APPLY_STATUS_APPLIED,
    APPLY_STATUS_MANUAL_REQUIRED,
    MERGED_MANUAL_APPLY_REQUIRED,
)

from secops_engine_sdk.agents.runtime import (
    DisconnectedSecOpsAdapter as _DisconnectedSecOpsAdapter,  # noqa: F401 - used by tests
    SecOpsRuntime,
)
import logging
from fastapi import APIRouter
from secops_engine_sdk.clients.web.deps import RuntimeDep
from secops_engine_sdk.clients.web._shared import (
    _proposal_to_dict,
)
from secops_engine_sdk.clients.web.auth import (
    _resolve_session_operator,
)

# One logger for the web console, so log records keep the historical name.
logger = logging.getLogger("secops_engine_sdk.clients.web.server")

router = APIRouter()


class ApproveProposalRequest(BaseModel):
    merged_by: str = Field(default="secops-operator", description="Identifier of human approving mutation")
    approval_note: Optional[str] = Field(default=None, description="Operator justification recorded with the merge")
    override_preflight: bool = Field(default=False, description="Explicitly approve despite a failed syntax preflight")
    override_reason: Optional[str] = Field(default=None, description="Required justification when override_preflight is set")
    expected_content_sha256: Optional[str] = Field(
        default=None,
        description="SHA-256 digest of the reviewed diff and payload (content_sha256 from GET /api/proposals/{id}). Required.",
    )


class MarkAppliedRequest(BaseModel):
    applied_by: str = Field(default="secops-operator", description="Human who applied the change in SecOps")
    note: str = Field(..., description="What was applied and where (min 10 chars)")


class AbandonProposalRequest(BaseModel):
    abandoned_by: str = Field(default="secops-operator", description="Human deciding not to apply the change")
    reason: str = Field(..., description="Why the approved change will not be applied (min 10 chars)")


class RejectProposalRequest(BaseModel):
    reason: str = Field(..., description="Explanation of why change was rejected")
    rejected_by: str = Field(default="secops-operator", description="Reviewer identifier")


@router.get("/api/proposals")
async def list_proposals(rt: RuntimeDep, 
    status: Optional[str] = Query(None, description="Filter: OPEN, MERGED, REJECTED"),
    subsystem: Optional[str] = Query(None, description="Subsystem filter"),
) -> List[Dict[str, Any]]:
    """Lists change proposals from Gas Town .proposals/ repository."""
    proposals = rt.proposal_manager.list_proposals(status=status, subsystem=subsystem)
    return [_proposal_to_dict(p) for p in proposals]


@router.get("/api/proposals/{proposal_id}")
async def get_proposal(rt: RuntimeDep, proposal_id: str) -> Dict[str, Any]:
    """Retrieves full details of a single change proposal."""
    try:
        p = rt.proposal_manager.get_proposal(proposal_id)
        return {**_proposal_to_dict(p), "mutation_payload": p.mutation_payload}
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"Proposal '{proposal_id}' not found.")


@router.post("/api/proposals/{proposal_id}/approve")
async def approve_proposal(rt: RuntimeDep, 
    proposal_id: str,
    body: ApproveProposalRequest,
    request: Request,
) -> Dict[str, Any]:
    """Approves and merges a change proposal, applying live SecOps mutation."""
    approver = getattr(request.state, "operator_id", None) or _resolve_session_operator(request)
    try:
        proposal = rt.proposal_manager.get_proposal(proposal_id)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"Proposal '{proposal_id}' not found.")

    if not (body.expected_content_sha256 or "").strip():
        raise HTTPException(
            status_code=422,
            detail={
                "code": "CONTENT_DIGEST_REQUIRED",
                "message": "expected_content_sha256 is required: approve the exact diff and payload you reviewed.",
            },
        )

    try:
        res = rt.proposal_manager.approve_and_merge(
            proposal_id=proposal_id,
            engine=rt.engine,
            merged_by=approver,
            lifecycle_manager=rt.lifecycle_manager,
            approval_note=body.approval_note,
            override_preflight=body.override_preflight,
            override_reason=body.override_reason,
            expected_content_sha256=body.expected_content_sha256,
        )
    except ApprovalPolicyError as policy_err:
        status = 422 if policy_err.code in (
            ApprovalPolicyError.PREFLIGHT_FAILED,
            ApprovalPolicyError.OVERRIDE_REASON_REQUIRED,
        ) else 403
        raise HTTPException(status_code=status, detail=policy_err.to_dict())
    except StaleTargetError as stale_err:
        status = 409 if stale_err.code == StaleTargetError.STALE_TARGET else 503
        raise HTTPException(status_code=status, detail=stale_err.to_dict())
    except ValueError as state_err:
        raise HTTPException(status_code=409, detail=str(state_err))

    if not res.success:
        if res.status == APPLIED_NOT_RECORDED:
            # The SecOps write went through; only the bookkeeping failed. Say so explicitly
            # so the operator does not retry (retries are refused by the APPLYING marker).
            raise HTTPException(
                status_code=500,
                detail={"code": APPLIED_NOT_RECORDED, "message": res.error_message},
            )
        raise HTTPException(status_code=500, detail=f"Mutation failed: {res.error_message}")

    manual = res.status == MERGED_MANUAL_APPLY_REQUIRED
    target_stream = _proposal_stream(proposal)
    if manual:
        content = (
            f"🛠️ **Change Proposal Approved — Apply Manually**: `{proposal_id}`\n\n"
            f"- **Approved By**: {approver}\n"
            + (f"- **Approval Note**: {body.approval_note}\n" if body.approval_note else "")
            + f"- **Target**: `{proposal.target_resource_id}` ({proposal.action_type})\n\n"
            f"**Nothing was changed in SecOps.** There is no automated write for `{proposal.action_type}`. "
            f"Apply the diff in SecOps, then use **Mark applied** on the proposal so the patrol can verify it."
        )
    else:
        content = (
            f"✅ **Change Proposal Merged**: `{proposal_id}`\n\n"
            f"- **Approved By**: {approver}\n"
            + (f"- **Approval Note**: {body.approval_note}\n" if body.approval_note else "")
            + f"- **Target**: `{proposal.target_resource_id}` ({proposal.action_type})\n"
            f"- **Git Commit**: `{res.commit_hash or 'HEAD'}`\n\n"
            f"Production mutation executed successfully via SecOpsEngine."
        )
    rt.chat_store.add_message(
        stream=target_stream,
        topic="rule-proposals",
        sender_handle=proposal.author,
        sender_type="agent",
        content=content,
        proposal_id=proposal_id,
        widget={
            "type": "hitl_proposal_card",
            "proposal_id": proposal_id,
            "status": "MERGED",
            "apply_status": APPLY_STATUS_MANUAL_REQUIRED if manual else APPLY_STATUS_APPLIED,
            "title": proposal.title,
            "target_resource_id": proposal.target_resource_id,
            "action_type": proposal.action_type,
            "merged_by": approver,
            "commit_hash": res.commit_hash,
        },
    )

    # Only a change that is live resolves the matching to-dos; a manual apply waits for Mark applied.
    if not manual:
        _cascade_resolve_todos(rt, proposal, approver, f"Resolved via approved proposal {proposal_id}")

    return asdict(res)


@router.post("/api/proposals/{proposal_id}/mark-applied")
async def mark_proposal_applied(rt: RuntimeDep, proposal_id: str, body: MarkAppliedRequest, request: Request) -> Dict[str, Any]:
    """Records that a human applied an approved manual-apply proposal in SecOps."""
    operator_actor = getattr(request.state, "operator_id", None) or _resolve_session_operator(request)
    try:
        proposal = rt.proposal_manager.mark_manually_applied(
            proposal_id=proposal_id,
            applied_by=operator_actor,
            note=body.note,
            lifecycle_manager=rt.lifecycle_manager,
        )
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"Proposal '{proposal_id}' not found.")
    except ApprovalPolicyError as policy_err:
        raise HTTPException(status_code=403, detail=policy_err.to_dict())
    except ValueError as state_err:
        raise HTTPException(status_code=409, detail=str(state_err))

    rt.chat_store.add_message(
        stream=_proposal_stream(proposal),
        topic="rule-proposals",
        sender_handle=proposal.author,
        sender_type="agent",
        content=(
            f"✅ **Change Applied Manually**: `{proposal_id}`\n\n"
            f"- **Applied By**: {operator_actor}\n"
            f"- **Note**: {proposal.apply_note}\n"
            f"- **Target**: `{proposal.target_resource_id}` ({proposal.action_type})"
            + ("\n\nThe linked issue is now APPLIED; the next patrol will verify and close it." if proposal.issue_id else "")
        ),
        proposal_id=proposal_id,
        widget={
            "type": "hitl_proposal_card",
            "proposal_id": proposal_id,
            "status": "MERGED",
            "apply_status": proposal.apply_status,
            "title": proposal.title,
            "target_resource_id": proposal.target_resource_id,
            "action_type": proposal.action_type,
            "merged_by": proposal.merged_by,
            "commit_hash": proposal.merge_commit,
        },
    )
    _cascade_resolve_todos(rt, proposal, operator_actor, f"Resolved via manually applied proposal {proposal_id}")
    return {
        "proposal_id": proposal_id,
        "apply_status": proposal.apply_status,
        "applied_by": proposal.applied_by,
        "applied_at": proposal.applied_at,
        "issue_id": proposal.issue_id,
    }


@router.post("/api/proposals/{proposal_id}/abandon")
async def abandon_proposal(rt: RuntimeDep, proposal_id: str, body: AbandonProposalRequest, request: Request) -> Dict[str, Any]:
    """Records that a human decided not to apply an approved manual-apply proposal."""
    operator_actor = getattr(request.state, "operator_id", None) or _resolve_session_operator(request)
    try:
        proposal = rt.proposal_manager.abandon_manual_apply(
            proposal_id=proposal_id,
            abandoned_by=operator_actor,
            reason=body.reason,
            lifecycle_manager=rt.lifecycle_manager,
        )
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"Proposal '{proposal_id}' not found.")
    except ApprovalPolicyError as policy_err:
        raise HTTPException(status_code=403, detail=policy_err.to_dict())
    except ValueError as state_err:
        raise HTTPException(status_code=409, detail=str(state_err))

    rt.chat_store.add_message(
        stream=_proposal_stream(proposal),
        topic="rule-proposals",
        sender_handle=proposal.author,
        sender_type="agent",
        content=(
            f"🚫 **Approved Change Abandoned**: `{proposal_id}`\n\n"
            f"- **Abandoned By**: {operator_actor}\n"
            f"- **Reason**: {proposal.abandon_reason}\n"
            f"- **Target**: `{proposal.target_resource_id}` ({proposal.action_type})\n\n"
            "Nothing was changed in SecOps."
            + (f" Issue `{proposal.issue_id}` needs a human: requeue it with guidance or close it."
               if proposal.issue_id else "")
        ),
        proposal_id=proposal_id,
        widget={
            "type": "hitl_proposal_card",
            "proposal_id": proposal_id,
            "status": "MERGED",
            "apply_status": proposal.apply_status,
            "title": proposal.title,
            "target_resource_id": proposal.target_resource_id,
            "action_type": proposal.action_type,
            "merged_by": proposal.merged_by,
            "abandoned_by": proposal.abandoned_by,
            "abandon_reason": proposal.abandon_reason,
            "commit_hash": proposal.merge_commit,
        },
    )
    return {
        "proposal_id": proposal_id,
        "apply_status": proposal.apply_status,
        "abandoned_by": proposal.abandoned_by,
        "abandoned_at": proposal.abandoned_at,
        "issue_id": proposal.issue_id,
    }


def _proposal_stream(proposal: Any) -> str:
    return "detections" if "rule" in (proposal.subsystem or "") else "general"


def _cascade_resolve_todos(rt: SecOpsRuntime, proposal: Any, resolved_by: str, resolution: str) -> None:
    """Resolves pending to-dos that mention the proposal's target."""
    if not proposal.target_resource_id:
        return
    try:
        pending_todos = rt.evidence_store.list_todos(status="PENDING")
        for td in pending_todos:
            t_desc = f"{td.get('title', '')} {td.get('description', '')} {td.get('target_resource_id', '')}"
            if proposal.target_resource_id in t_desc:
                tid = td.get("todo_id") or td.get("id")
                if tid:
                    rt.evidence_store.update_todo_status(
                        todo_id=tid,
                        status="RESOLVED",
                        resolved_by=resolved_by,
                        proposal_id=proposal.id,
                        resolution=resolution,
                    )
    except Exception as e:
        logger.warning("Could not cascade resolution to todos: %s", e)


@router.post("/api/proposals/{proposal_id}/reject")
async def reject_proposal(rt: RuntimeDep, 
    proposal_id: str,
    body: RejectProposalRequest,
    request: Request,
) -> Dict[str, Any]:
    """Rejects a change proposal."""
    operator_actor = getattr(request.state, "operator_id", None) or _resolve_session_operator(request)
    try:
        proposal = rt.proposal_manager.reject_proposal(
            proposal_id=proposal_id,
            reason=body.reason,
            rejected_by=operator_actor,
            lifecycle_manager=rt.lifecycle_manager,
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

    # Cascade dismissal to any matching pending tasks in Evidence Fabric
    if proposal.target_resource_id:
        try:
            pending_todos = rt.evidence_store.list_todos(status="PENDING")
            for td in pending_todos:
                t_desc = f"{td.get('title', '')} {td.get('description', '')} {td.get('target_resource_id', '')}"
                if proposal.target_resource_id in t_desc:
                    tid = td.get("todo_id") or td.get("id")
                    if tid:
                        rt.evidence_store.update_todo_status(
                            todo_id=tid,
                            status="RESOLVED",
                            resolved_by=operator_actor,
                            proposal_id=proposal_id,
                            resolution=f"Dismissed via rejected proposal {proposal_id}: {body.reason}",
                        )
        except Exception as e:
            logger.warning("Could not cascade rejection dismissal to todos: %s", e)

    target_stream = "detections" if "rule" in proposal.subsystem else "general"
    rt.chat_store.add_message(
        stream=target_stream,
        topic="rule-proposals",
        sender_handle=proposal.author,
        sender_type="agent",
        content=(
            f"❌ **Change Proposal Rejected**: `{proposal_id}`\n\n"
            f"- **Rejected By**: {operator_actor}\n"
            f"- **Reason**: {body.reason}"
        ),
        proposal_id=proposal_id,
        widget={
            "type": "hitl_proposal_card",
            "proposal_id": proposal_id,
            "status": "REJECTED",
            "title": proposal.title,
            "rejection_reason": body.reason,
        },
    )

    return {
        "status": "REJECTED",
        "proposal_id": proposal_id,
        "reason": body.reason,
    }
