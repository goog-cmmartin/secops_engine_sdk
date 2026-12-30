"""ProposalService: the human decisions on change proposals, shared by every front end.

Approve, reject, abandon and mark-applied each call the same ProposalManager
method, post the same chat card (the audit trail operators see in the console),
and resolve the same to-dos, whether the request comes from the web console or
the ``secops proposals`` CLI. Front ends only resolve the operator identity and
map errors to their own presentation (HTTP status or exit code).

Errors propagate unchanged from ProposalManager (``FileNotFoundError``,
``ApprovalPolicyError``, ``StaleTargetError``, ``ValueError``), plus the
``ProposalServiceError`` subclasses below.
"""

from dataclasses import dataclass
import logging
from typing import Any, Dict, Optional

from secops_engine_sdk.agents.core.proposal_manager import (
    APPLIED_NOT_RECORDED,
    APPLY_STATUS_APPLIED,
    APPLY_STATUS_MANUAL_REQUIRED,
    MERGED_MANUAL_APPLY_REQUIRED,
)
from secops_engine_sdk.agents.runtime.runtime import SecOpsRuntime

# The web console's logger name, so these records read the same as before the move.
logger = logging.getLogger("secops_engine_sdk.clients.web.server")


class ProposalServiceError(Exception):
    """Base class for service-level refusals (not raised by ProposalManager itself)."""

    code = "PROPOSAL_SERVICE_ERROR"

    def to_dict(self) -> Dict[str, str]:
        return {"code": self.code, "message": str(self)}


class DigestRequiredError(ProposalServiceError):
    """Approval without the content digest of the reviewed diff and payload."""

    code = "CONTENT_DIGEST_REQUIRED"


class AppliedNotRecordedError(ProposalServiceError):
    """The SecOps write went through but bookkeeping failed; do not retry."""

    code = APPLIED_NOT_RECORDED


class MutationFailedError(ProposalServiceError):
    """The approved change could not be applied in SecOps."""

    code = "MUTATION_FAILED"


@dataclass
class ApproveOutcome:
    result: Any  # proposal_manager merge result (dataclass)
    proposal: Any
    manual: bool


def proposal_stream(proposal: Any) -> str:
    return "detections" if "rule" in (proposal.subsystem or "") else "general"


def _actor_label(actor: str, identity_source: Optional[str]) -> str:
    return f"{actor} ({identity_source})" if identity_source else actor


class ProposalService:
    """Human decisions on change proposals, over one SecOpsRuntime."""

    def __init__(self, runtime: SecOpsRuntime):
        self.rt = runtime

    def approve(
        self,
        proposal_id: str,
        approver: str,
        expected_content_sha256: Optional[str],
        approval_note: Optional[str] = None,
        override_preflight: bool = False,
        override_reason: Optional[str] = None,
        identity_source: Optional[str] = None,
    ) -> ApproveOutcome:
        """Approves and merges a change proposal, applying the live SecOps mutation."""
        rt = self.rt
        proposal = rt.proposal_manager.get_proposal(proposal_id)

        if not (expected_content_sha256 or "").strip():
            raise DigestRequiredError(
                "expected_content_sha256 is required: approve the exact diff and payload you reviewed."
            )

        res = rt.proposal_manager.approve_and_merge(
            proposal_id=proposal_id,
            engine=rt.engine,
            merged_by=approver,
            lifecycle_manager=rt.lifecycle_manager,
            approval_note=approval_note,
            override_preflight=override_preflight,
            override_reason=override_reason,
            expected_content_sha256=expected_content_sha256,
        )

        if not res.success:
            if res.status == APPLIED_NOT_RECORDED:
                # The SecOps write went through; only the bookkeeping failed. Say so explicitly
                # so the operator does not retry (retries are refused by the APPLYING marker).
                raise AppliedNotRecordedError(res.error_message)
            raise MutationFailedError(f"Mutation failed: {res.error_message}")

        manual = res.status == MERGED_MANUAL_APPLY_REQUIRED
        target_stream = proposal_stream(proposal)
        approved_by = _actor_label(approver, identity_source)
        if manual:
            content = (
                f"🛠️ **Change Proposal Approved — Apply Manually**: `{proposal_id}`\n\n"
                f"- **Approved By**: {approved_by}\n"
                + (f"- **Approval Note**: {approval_note}\n" if approval_note else "")
                + f"- **Target**: `{proposal.target_resource_id}` ({proposal.action_type})\n\n"
                f"**Nothing was changed in SecOps.** There is no automated write for `{proposal.action_type}`. "
                f"Apply the diff in SecOps, then use **Mark applied** on the proposal so the patrol can verify it."
            )
        else:
            content = (
                f"✅ **Change Proposal Merged**: `{proposal_id}`\n\n"
                f"- **Approved By**: {approved_by}\n"
                + (f"- **Approval Note**: {approval_note}\n" if approval_note else "")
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
            self._cascade_resolve_todos(proposal, approver, f"Resolved via approved proposal {proposal_id}")

        return ApproveOutcome(result=res, proposal=proposal, manual=manual)

    def mark_applied(
        self,
        proposal_id: str,
        operator: str,
        note: str,
        identity_source: Optional[str] = None,
    ) -> Any:
        """Records that a human applied an approved manual-apply proposal in SecOps."""
        rt = self.rt
        proposal = rt.proposal_manager.mark_manually_applied(
            proposal_id=proposal_id,
            applied_by=operator,
            note=note,
            lifecycle_manager=rt.lifecycle_manager,
        )

        rt.chat_store.add_message(
            stream=proposal_stream(proposal),
            topic="rule-proposals",
            sender_handle=proposal.author,
            sender_type="agent",
            content=(
                f"✅ **Change Applied Manually**: `{proposal_id}`\n\n"
                f"- **Applied By**: {_actor_label(operator, identity_source)}\n"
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
        self._cascade_resolve_todos(proposal, operator, f"Resolved via manually applied proposal {proposal_id}")
        return proposal

    def abandon(
        self,
        proposal_id: str,
        operator: str,
        reason: str,
        identity_source: Optional[str] = None,
    ) -> Any:
        """Records that a human decided not to apply an approved manual-apply proposal."""
        rt = self.rt
        proposal = rt.proposal_manager.abandon_manual_apply(
            proposal_id=proposal_id,
            abandoned_by=operator,
            reason=reason,
            lifecycle_manager=rt.lifecycle_manager,
        )

        rt.chat_store.add_message(
            stream=proposal_stream(proposal),
            topic="rule-proposals",
            sender_handle=proposal.author,
            sender_type="agent",
            content=(
                f"🚫 **Approved Change Abandoned**: `{proposal_id}`\n\n"
                f"- **Abandoned By**: {_actor_label(operator, identity_source)}\n"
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
        return proposal

    def reject(
        self,
        proposal_id: str,
        operator: str,
        reason: str,
        identity_source: Optional[str] = None,
    ) -> Any:
        """Rejects a change proposal."""
        rt = self.rt
        proposal = rt.proposal_manager.reject_proposal(
            proposal_id=proposal_id,
            reason=reason,
            rejected_by=operator,
            lifecycle_manager=rt.lifecycle_manager,
        )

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
                                resolved_by=operator,
                                proposal_id=proposal_id,
                                resolution=f"Dismissed via rejected proposal {proposal_id}: {reason}",
                            )
            except Exception as e:  # noqa: BLE001 - to-do cascade is best effort; logged
                logger.warning("Could not cascade rejection dismissal to todos: %s", e)

        target_stream = "detections" if "rule" in proposal.subsystem else "general"
        rt.chat_store.add_message(
            stream=target_stream,
            topic="rule-proposals",
            sender_handle=proposal.author,
            sender_type="agent",
            content=(
                f"❌ **Change Proposal Rejected**: `{proposal_id}`\n\n"
                f"- **Rejected By**: {_actor_label(operator, identity_source)}\n"
                f"- **Reason**: {reason}"
            ),
            proposal_id=proposal_id,
            widget={
                "type": "hitl_proposal_card",
                "proposal_id": proposal_id,
                "status": "REJECTED",
                "title": proposal.title,
                "rejection_reason": reason,
            },
        )
        return proposal

    def _cascade_resolve_todos(self, proposal: Any, resolved_by: str, resolution: str) -> None:
        """Resolves pending to-dos that mention the proposal's target."""
        rt = self.rt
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
        except Exception as e:  # noqa: BLE001 - to-do cascade is best effort; logged
            logger.warning("Could not cascade resolution to todos: %s", e)
