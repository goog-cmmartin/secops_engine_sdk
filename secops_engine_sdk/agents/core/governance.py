"""Governance models for the SOC operating system: issues, leases, change records, communication policy."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

from typing import Any, Dict, List, Optional
from secops_engine_sdk.engine.domain.issues import (
    IssueLifecycleStatus,
    IssueSeverity,
)


# ==============================================================================
# SOC Operating System: Issue, Event, Lease & Work Queue Models
# ==============================================================================

class OperationalPlane(str, Enum):
    """The 7 operational planes of the autonomous SOC."""
    DATA = "data"
    DETECTION = "detection"
    AUTOMATION = "automation"
    PLATFORM = "platform"
    GOVERNANCE = "governance"
    IMPROVEMENT = "improvement"
    EXTERNAL = "external"


class AuthorityTier(str, Enum):
    """Action-bound authority classification."""
    TIER_1_AUTONOMOUS = "TIER_1_AUTONOMOUS"
    TIER_2_PEER_REVIEW = "TIER_2_PEER_REVIEW"
    TIER_3_HUMAN_APPROVAL = "TIER_3_HUMAN_APPROVAL"


@dataclass
class IssueSource:
    """Provenance and sensing origin of an issue."""
    deacon_id: str
    observed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    evidence_fabric_uris: List[str] = field(default_factory=list)
    initial_metrics: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "deacon_id": self.deacon_id,
            "observed_at": self.observed_at,
            "evidence_fabric_uris": self.evidence_fabric_uris,
            "initial_metrics": self.initial_metrics,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> IssueSource:
        return cls(
            deacon_id=data.get("deacon_id", ""),
            observed_at=data.get("observed_at", datetime.now(timezone.utc).isoformat()),
            evidence_fabric_uris=data.get("evidence_fabric_uris", []),
            initial_metrics=data.get("initial_metrics", {}),
        )


@dataclass
class IssueProblem:
    """The observed versus desired state definition."""
    title: str
    description: str = ""
    observed_state: Dict[str, Any] = field(default_factory=dict)
    desired_state: Dict[str, Any] = field(default_factory=dict)
    affected_objects: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "title": self.title,
            "description": self.description,
            "observed_state": self.observed_state,
            "desired_state": self.desired_state,
            "affected_objects": self.affected_objects,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> IssueProblem:
        return cls(
            title=data.get("title", ""),
            description=data.get("description", ""),
            observed_state=data.get("observed_state", {}),
            desired_state=data.get("desired_state", {}),
            affected_objects=data.get("affected_objects", []),
        )


@dataclass
class IssueRouting:
    """Capability requirements and claim status."""
    requires_capabilities: Dict[str, int] = field(default_factory=dict)
    claimed_by: Optional[str] = None
    claim_timestamp: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "requires_capabilities": self.requires_capabilities,
            "claimed_by": self.claimed_by,
            "claim_timestamp": self.claim_timestamp,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> IssueRouting:
        return cls(
            requires_capabilities=data.get("requires_capabilities", {}),
            claimed_by=data.get("claimed_by"),
            claim_timestamp=data.get("claim_timestamp"),
        )


@dataclass
class IssueGovernance:
    """Authority tier and validation criteria."""
    required_authority_tier: str = AuthorityTier.TIER_2_PEER_REVIEW.value
    validation_criteria: List[str] = field(default_factory=list)
    rollback_spec: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "required_authority_tier": self.required_authority_tier,
            "validation_criteria": self.validation_criteria,
            "rollback_spec": self.rollback_spec,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> IssueGovernance:
        return cls(
            required_authority_tier=data.get("required_authority_tier", AuthorityTier.TIER_2_PEER_REVIEW.value),
            validation_criteria=data.get("validation_criteria", []),
            rollback_spec=data.get("rollback_spec", {}),
        )


@dataclass
class Lease:
    """Distributed lease tracking worker assignment and heartbeat expiry."""
    owner: str
    acquired_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    expires_at: str = ""
    generation: int = 1

    def is_expired(self) -> bool:
        if not self.expires_at:
            return True
        try:
            clean = self.expires_at.replace("Z", "+00:00")
            exp = datetime.fromisoformat(clean)
            return datetime.now(timezone.utc) > exp
        except Exception:
            return True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "owner": self.owner,
            "holder_agent": self.owner,
            "acquired_at": self.acquired_at,
            "expires_at": self.expires_at,
            "generation": self.generation,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> Lease:
        return cls(
            owner=data.get("owner", ""),
            acquired_at=data.get("acquired_at", datetime.now(timezone.utc).isoformat()),
            expires_at=data.get("expires_at", ""),
            generation=int(data.get("generation", 1)),
        )


@dataclass
class AgentCapabilityProfile:
    """Advertised capability profile of a worker agent in the fleet."""
    agent_handle: str
    capabilities: Dict[str, int] = field(default_factory=dict)
    operational_planes: List[str] = field(default_factory=list)
    status: str = "ONLINE"  # ONLINE, BUSY, OFFLINE
    current_lease_id: Optional[str] = None
    max_concurrent_leases: int = 3
    heartbeat_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    version: str = "1.0.0"

    def satisfies(self, required: Dict[str, int]) -> bool:
        """Evaluates whether this agent possesses all required capabilities at sufficient levels."""
        for cap, min_level in required.items():
            if self.capabilities.get(cap, 0) < min_level:
                return False
        return True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "agent_handle": self.agent_handle,
            "capabilities": self.capabilities,
            "operational_planes": self.operational_planes,
            "status": self.status,
            "current_lease_id": self.current_lease_id,
            "max_concurrent_leases": self.max_concurrent_leases,
            "heartbeat_at": self.heartbeat_at,
            "version": self.version,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> AgentCapabilityProfile:
        return cls(
            agent_handle=data.get("agent_handle", ""),
            capabilities=data.get("capabilities", {}),
            operational_planes=data.get("operational_planes", []),
            status=data.get("status", "ONLINE"),
            current_lease_id=data.get("current_lease_id"),
            max_concurrent_leases=int(data.get("max_concurrent_leases", 3)),
            heartbeat_at=data.get("heartbeat_at", datetime.now(timezone.utc).isoformat()),
            version=data.get("version", "1.0.0"),
        )


@dataclass
class IssueEvent:
    """Append-only state transition event for the durable Git ledger."""
    event_id: str
    issue_id: str
    sequence: int
    transition_type: str  # OBSERVED, QUALIFIED, CLAIMED, PROPOSAL_CREATED, VALIDATION_RECORDED, APPROVED, APPLIED, VERIFIED, CLOSED
    actor: str
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    details: Dict[str, Any] = field(default_factory=dict)
    evidence_refs: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "issue_id": self.issue_id,
            "sequence": self.sequence,
            "transition_type": self.transition_type,
            "transition": self.transition_type,
            "actor": self.actor,
            "timestamp": self.timestamp,
            "details": self.details,
            "metadata": self.details,
            "evidence_refs": self.evidence_refs,
            "evidence_references": self.evidence_refs,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> IssueEvent:
        return cls(
            event_id=data.get("event_id", ""),
            issue_id=data.get("issue_id", ""),
            sequence=int(data.get("sequence", 0)),
            transition_type=data.get("transition_type", ""),
            actor=data.get("actor", ""),
            timestamp=data.get("timestamp", datetime.now(timezone.utc).isoformat()),
            details=data.get("details", {}),
            evidence_refs=data.get("evidence_refs", []),
        )


@dataclass
class SOCIssue:
    """Canonical SOC Work Item representing an operational condition requiring attention."""
    id: str
    type: str  # e.g. "parser_drop_spike", "rfc1918_collision_risk", "rule_decay"
    plane: str = OperationalPlane.DATA.value
    status: str = IssueLifecycleStatus.AVAILABLE.value
    severity: str = IssueSeverity.MEDIUM.value
    confidence: float = 1.0
    priority_score: int = 50
    source: IssueSource = field(default_factory=lambda: IssueSource(deacon_id=""))
    problem: IssueProblem = field(default_factory=lambda: IssueProblem(title=""))
    routing: IssueRouting = field(default_factory=IssueRouting)
    governance: IssueGovernance = field(default_factory=IssueGovernance)
    lease: Optional[Lease] = None
    attempts: List[Dict[str, Any]] = field(default_factory=list)
    active_proposal_id: Optional[str] = None
    applied_change_id: Optional[str] = None
    references: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    closed_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "issue_id": self.id,
            "type": self.type,
            "plane": self.plane,
            "operational_plane": self.plane,
            "status": self.status,
            "severity": self.severity,
            "confidence": self.confidence,
            "priority_score": self.priority_score,
            "source": self.source.to_dict() if hasattr(self.source, "to_dict") else self.source,
            "problem": self.problem.to_dict() if hasattr(self.problem, "to_dict") else self.problem,
            "routing": self.routing.to_dict() if hasattr(self.routing, "to_dict") else self.routing,
            "governance": self.governance.to_dict() if hasattr(self.governance, "to_dict") else self.governance,
            "lease": self.lease.to_dict() if self.lease else None,
            "attempts": self.attempts,
            "active_proposal_id": self.active_proposal_id,
            "applied_change_id": self.applied_change_id,
            "references": self.references,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "closed_at": self.closed_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> SOCIssue:
        src_raw = data.get("source", {})
        source = IssueSource.from_dict(src_raw) if isinstance(src_raw, dict) else src_raw
        prob_raw = data.get("problem", {})
        problem = IssueProblem.from_dict(prob_raw) if isinstance(prob_raw, dict) else prob_raw
        rout_raw = data.get("routing", {})
        routing = IssueRouting.from_dict(rout_raw) if isinstance(rout_raw, dict) else rout_raw
        gov_raw = data.get("governance", {})
        governance = IssueGovernance.from_dict(gov_raw) if isinstance(gov_raw, dict) else gov_raw
        lease_raw = data.get("lease")
        lease = Lease.from_dict(lease_raw) if isinstance(lease_raw, dict) else None

        return cls(
            id=data.get("id", ""),
            type=data.get("type", "operational_issue"),
            plane=data.get("plane", OperationalPlane.DATA.value),
            status=data.get("status", IssueLifecycleStatus.AVAILABLE.value),
            severity=data.get("severity", IssueSeverity.MEDIUM.value),
            confidence=float(data.get("confidence", 1.0)),
            priority_score=int(data.get("priority_score", 50)),
            source=source,
            problem=problem,
            routing=routing,
            governance=governance,
            lease=lease,
            attempts=data.get("attempts", []),
            active_proposal_id=data.get("active_proposal_id"),
            applied_change_id=data.get("applied_change_id"),
            references=data.get("references", {}),
            created_at=data.get("created_at", datetime.now(timezone.utc).isoformat()),
            updated_at=data.get("updated_at", datetime.now(timezone.utc).isoformat()),
            closed_at=data.get("closed_at"),
        )


@dataclass
class ChangeRecord:
    """Record of an actually applied mutation to Google SecOps production state."""
    change_id: str
    issue_id: str
    proposal_id: str
    subsystem: str
    target_resource_id: str
    applied_by: str
    applied_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    commit_sha: Optional[str] = None
    api_response: Dict[str, Any] = field(default_factory=dict)
    status: str = "APPLIED"  # APPLIED, ROLLED_BACK

    def to_dict(self) -> Dict[str, Any]:
        return {
            "change_id": self.change_id,
            "issue_id": self.issue_id,
            "proposal_id": self.proposal_id,
            "subsystem": self.subsystem,
            "target_resource_id": self.target_resource_id,
            "applied_by": self.applied_by,
            "applied_at": self.applied_at,
            "commit_sha": self.commit_sha,
            "api_response": self.api_response,
            "status": self.status,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> ChangeRecord:
        return cls(
            change_id=data.get("change_id", ""),
            issue_id=data.get("issue_id", ""),
            proposal_id=data.get("proposal_id", ""),
            subsystem=data.get("subsystem", ""),
            target_resource_id=data.get("target_resource_id", ""),
            applied_by=data.get("applied_by", ""),
            applied_at=data.get("applied_at", datetime.now(timezone.utc).isoformat()),
            commit_sha=data.get("commit_sha"),
            api_response=data.get("api_response", {}),
            status=data.get("status", "APPLIED"),
        )


@dataclass
class VerificationProof:
    """Post-deployment telemetry proof confirming an issue is verified and resolved."""
    verification_id: str
    change_id: str
    issue_id: str
    verified_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    verifier_actor: str = ""
    cleared: bool = True
    metrics_before: Dict[str, Any] = field(default_factory=dict)
    metrics_after: Dict[str, Any] = field(default_factory=dict)
    summary: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verification_id": self.verification_id,
            "change_id": self.change_id,
            "issue_id": self.issue_id,
            "verified_at": self.verified_at,
            "verifier_actor": self.verifier_actor,
            "cleared": self.cleared,
            "metrics_before": self.metrics_before,
            "metrics_after": self.metrics_after,
            "summary": self.summary,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> VerificationProof:
        return cls(
            verification_id=data.get("verification_id", ""),
            change_id=data.get("change_id", ""),
            issue_id=data.get("issue_id", ""),
            verified_at=data.get("verified_at", datetime.now(timezone.utc).isoformat()),
            verifier_actor=data.get("verifier_actor", ""),
            cleared=bool(data.get("cleared", True)),
            metrics_before=data.get("metrics_before", {}),
            metrics_after=data.get("metrics_after", {}),
            summary=data.get("summary", ""),
        )
