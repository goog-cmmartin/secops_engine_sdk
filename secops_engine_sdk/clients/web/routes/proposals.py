"""Web console API: Gas Town change proposals: list, inspect, approve, reject, abandon, mark applied."""

from dataclasses import asdict
from typing import Any, Dict, List, Optional

from fastapi import HTTPException, Query, Request
from pydantic import BaseModel, Field

from secops_engine_sdk.agents.core.approval_policy import ApprovalPolicyError
from secops_engine_sdk.agents.core.target_baseline import StaleTargetError

from secops_engine_sdk.agents.runtime.proposals import (
    AppliedNotRecordedError,
    DigestRequiredError,
    MutationFailedError,
    ProposalService,
)
from secops_engine_sdk.agents.runtime import (
    DisconnectedSecOpsAdapter as _DisconnectedSecOpsAdapter,  # noqa: F401 - used by tests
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
        outcome = ProposalService(rt).approve(
            proposal_id=proposal_id,
            approver=approver,
            expected_content_sha256=body.expected_content_sha256,
            approval_note=body.approval_note,
            override_preflight=body.override_preflight,
            override_reason=body.override_reason,
        )
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"Proposal '{proposal_id}' not found.")
    except DigestRequiredError as digest_err:
        raise HTTPException(status_code=422, detail=digest_err.to_dict())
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
    except AppliedNotRecordedError as unrecorded:
        raise HTTPException(status_code=500, detail=unrecorded.to_dict())
    except MutationFailedError as failed:
        raise HTTPException(status_code=500, detail=str(failed))
    return asdict(outcome.result)


@router.post("/api/proposals/{proposal_id}/mark-applied")
async def mark_proposal_applied(rt: RuntimeDep, proposal_id: str, body: MarkAppliedRequest, request: Request) -> Dict[str, Any]:
    """Records that a human applied an approved manual-apply proposal in SecOps."""
    operator_actor = getattr(request.state, "operator_id", None) or _resolve_session_operator(request)
    try:
        proposal = ProposalService(rt).mark_applied(proposal_id=proposal_id, operator=operator_actor, note=body.note)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"Proposal '{proposal_id}' not found.")
    except ApprovalPolicyError as policy_err:
        raise HTTPException(status_code=403, detail=policy_err.to_dict())
    except ValueError as state_err:
        raise HTTPException(status_code=409, detail=str(state_err))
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
        proposal = ProposalService(rt).abandon(proposal_id=proposal_id, operator=operator_actor, reason=body.reason)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"Proposal '{proposal_id}' not found.")
    except ApprovalPolicyError as policy_err:
        raise HTTPException(status_code=403, detail=policy_err.to_dict())
    except ValueError as state_err:
        raise HTTPException(status_code=409, detail=str(state_err))
    return {
        "proposal_id": proposal_id,
        "apply_status": proposal.apply_status,
        "abandoned_by": proposal.abandoned_by,
        "abandoned_at": proposal.abandoned_at,
        "issue_id": proposal.issue_id,
    }


@router.post("/api/proposals/{proposal_id}/reject")
async def reject_proposal(rt: RuntimeDep, 
    proposal_id: str,
    body: RejectProposalRequest,
    request: Request,
) -> Dict[str, Any]:
    """Rejects a change proposal."""
    operator_actor = getattr(request.state, "operator_id", None) or _resolve_session_operator(request)
    try:
        ProposalService(rt).reject(proposal_id=proposal_id, operator=operator_actor, reason=body.reason)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

    return {
        "status": "REJECTED",
        "proposal_id": proposal_id,
        "reason": body.reason,
    }
