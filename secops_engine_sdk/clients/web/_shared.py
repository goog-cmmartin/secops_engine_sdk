"""Helpers shared by more than one web router."""

from dataclasses import asdict
import logging
from typing import Any, Dict


from secops_engine_sdk.agents.core.proposal_manager import (
    has_executor,
)

from secops_engine_sdk.agents.runtime import (
    DisconnectedSecOpsAdapter as _DisconnectedSecOpsAdapter,  # noqa: F401 - used by tests
    )

# One logger for the web console, so log records keep the historical name.
logger = logging.getLogger("secops_engine_sdk.clients.web.server")


def _proposal_to_dict(p: Any) -> Dict[str, Any]:
    """Operator-facing proposal record (list, detail and inbox views)."""
    return {
        "id": p.id,
        "title": p.title,
        "author": p.author,
        "subsystem": p.subsystem,
        "target_resource_id": p.target_resource_id,
        "action_type": p.action_type,
        "status": p.status,
        "risk_level": p.risk_level,
        "created_at": p.created_at,
        "updated_at": p.updated_at,
        "merged_at": p.merged_at,
        "merged_by": p.merged_by,
        "merge_commit": p.merge_commit,
        "rejection_reason": p.rejection_reason,
        "approval_note": p.approval_note,
        "required_tier": p.required_tier,
        "preflight_override_reason": p.preflight_override_reason,
        "base_revision": p.base_revision,
        "base_verified_at_merge": p.base_verified_at_merge,
        "content_sha256": getattr(p, "content_sha256", None),
        "apply_status": p.apply_status,
        "applied_by": p.applied_by,
        "applied_at": p.applied_at,
        "apply_note": p.apply_note,
        "abandoned_by": p.abandoned_by,
        "abandoned_at": p.abandoned_at,
        "abandon_reason": p.abandon_reason,
        "issue_id": p.issue_id,
        "has_executor": has_executor(p.action_type),
        "preflight": asdict(p.preflight),
        "rationale": p.rationale,
        "proposed_diff": p.proposed_diff,
    }
