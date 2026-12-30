"""Observations, knowledge gaps, snapshots, and shift briefings."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from enum import Enum

from typing import Any, Dict, List, Optional


class CommunicationClass(str, Enum):
    """Classification of communication urgency and routing."""
    URGENT = "urgent"              # Immediate notification (Slack alert / urgent stream)
    OPERATIONAL = "operational"    # Issue/update in the work queue (Gas Town durability boundary)
    INFORMATIONAL = "informational"# Rolled into next scheduled shift briefing


@dataclass
class CommunicationPolicy:
    """Routing and notification policy attached to an observation or finding."""
    communication_class: str = CommunicationClass.OPERATIONAL.value
    urgency: str = "medium"  # critical, high, medium, low
    briefing: bool = True
    immediate_notification: bool = False
    target_channel: Optional[str] = None
    routing_class: Optional[Any] = None
    publish_to_chat: Optional[bool] = None
    channel: Optional[str] = None

    def __post_init__(self):
        if self.routing_class is not None:
            val = getattr(self.routing_class, "value", self.routing_class)
            self.communication_class = str(val).lower()
        if self.publish_to_chat is not None and not self.immediate_notification:
            self.immediate_notification = self.publish_to_chat
        if self.channel and not self.target_channel:
            self.target_channel = self.channel

    def to_dict(self) -> Dict[str, Any]:
        return {
            "communication_class": self.communication_class,
            "class": self.communication_class,
            "urgency": self.urgency,
            "briefing": self.briefing,
            "immediate_notification": self.immediate_notification,
            "target_channel": self.target_channel,
            "publish_to_chat": self.immediate_notification,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> CommunicationPolicy:
        if not isinstance(data, dict):
            return cls()
        c_class = data.get("communication_class") or data.get("class") or CommunicationClass.OPERATIONAL.value
        pub_chat = data.get("publish_to_chat")
        immed = bool(data.get("immediate_notification", False)) or bool(pub_chat) if pub_chat is not None else False
        return cls(
            communication_class=str(c_class).lower(),
            urgency=str(data.get("urgency", "medium")).lower(),
            briefing=bool(data.get("briefing", True)),
            immediate_notification=immed,
            target_channel=data.get("target_channel") or data.get("channel"),
            publish_to_chat=pub_chat,
        )


@dataclass
class SubjectRef:
    """Target subject of an observation or relationship."""
    type: str  # log_source, parser, rule, playbook, identity, integration, feed, tenant
    id: str

    def to_dict(self) -> Dict[str, Any]:
        return {"type": self.type, "id": self.id}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> SubjectRef:
        if not isinstance(data, dict):
            return cls(type="unknown", id=str(data))
        return cls(type=str(data.get("type", "unknown")), id=str(data.get("id", "")))


@dataclass
class ObserverRef:
    """Agent and execution run that produced an observation."""
    agent: str
    run_id: str = ""
    deacon: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"agent": self.agent, "run_id": self.run_id, "deacon": self.deacon}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> ObserverRef:
        if not isinstance(data, dict):
            return cls(agent=str(data))
        return cls(
            agent=str(data.get("agent", "")),
            run_id=str(data.get("run_id", "")),
            deacon=str(data.get("deacon", "")),
        )


@dataclass
class Observation:
    """Normalized assertion made by an autonomous agent about tenant operational state."""
    subject: SubjectRef
    predicate: str  # e.g. "parser_health", "volume_24h", "rule_decay", "iam_drift", "identity_density"
    value: Dict[str, Any]
    observed_by: ObserverRef
    observation_id: str = ""
    observed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    valid_until: str = field(
        default_factory=lambda: (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat()
    )
    confidence: float = 1.0

    scope: Dict[str, str] = field(default_factory=dict)
    evidence_refs: List[str] = field(default_factory=list)
    issue_id: Optional[str] = None
    communication: CommunicationPolicy = field(default_factory=CommunicationPolicy)
    policy: Optional[CommunicationPolicy] = None
    communication_policy: Optional[CommunicationPolicy] = None

    def __post_init__(self):
        if self.communication_policy is not None:
            self.communication = self.communication_policy
        elif self.policy is not None:
            self.communication = self.policy
        if not self.observation_id:
            now_str = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
            rnd = os.urandom(3).hex()
            self.observation_id = f"obs-{now_str}-{rnd}"


    def is_stale(self, as_of: Optional[datetime] = None) -> bool:
        ref = as_of or datetime.now(timezone.utc)
        try:
            val_dt = datetime.fromisoformat(self.valid_until.replace("Z", "+00:00"))
            return ref > val_dt
        except Exception:
            return False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "observation_id": self.observation_id,
            "subject": self.subject.to_dict(),
            "predicate": self.predicate,
            "value": self.value,
            "observed_by": self.observed_by.to_dict(),
            "observed_at": self.observed_at,
            "valid_until": self.valid_until,
            "confidence": self.confidence,
            "scope": self.scope,
            "evidence_refs": self.evidence_refs,
            "issue_id": self.issue_id,
            "communication": self.communication.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> Observation:
        return cls(
            observation_id=str(data.get("observation_id", "")),
            subject=SubjectRef.from_dict(data.get("subject", {})),
            predicate=str(data.get("predicate", "")),
            value=data.get("value", {}) if isinstance(data.get("value"), dict) else {},
            observed_by=ObserverRef.from_dict(data.get("observed_by", {})),
            observed_at=data.get("observed_at", datetime.now(timezone.utc).isoformat()),
            valid_until=data.get("valid_until", datetime.now(timezone.utc).isoformat()),
            confidence=float(data.get("confidence", 1.0)),
            scope=data.get("scope", {}) if isinstance(data.get("scope"), dict) else {},
            evidence_refs=list(data.get("evidence_refs", [])),
            issue_id=data.get("issue_id"),
            communication=CommunicationPolicy.from_dict(data.get("communication", {})),
        )


@dataclass
class KnowledgeGap:
    """An explicit unknown or unmapped operational state surfaced by the SOC."""
    gap_id: str
    category: str  # "ownership", "dependency", "governance", "staleness", "coverage"
    title: str
    description: str
    subject: Optional[SubjectRef] = None
    impact: str = "MEDIUM"  # CRITICAL, HIGH, MEDIUM, LOW
    recommendation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "gap_id": self.gap_id,
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "subject": self.subject.to_dict() if self.subject else None,
            "impact": self.impact,
            "recommendation": self.recommendation,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> KnowledgeGap:
        subj = SubjectRef.from_dict(data.get("subject", {})) if data.get("subject") else None
        return cls(
            gap_id=str(data.get("gap_id", "")),
            category=str(data.get("category", "coverage")),
            title=str(data.get("title", "")),
            description=str(data.get("description", "")),
            subject=subj,
            impact=str(data.get("impact", "MEDIUM")),
            recommendation=str(data.get("recommendation", "")),
        )


@dataclass
class KnowledgeSnapshot:
    """Authoritative snapshot answering: 'What does the SOC currently understand about itself?'"""
    snapshot_id: str
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    tenant_coverage: Dict[str, Any] = field(default_factory=dict)
    telemetry_health: Dict[str, Any] = field(default_factory=dict)
    parsing_health: Dict[str, Any] = field(default_factory=dict)
    detection_health: Dict[str, Any] = field(default_factory=dict)
    soar_health: Dict[str, Any] = field(default_factory=dict)
    governance_health: Dict[str, Any] = field(default_factory=dict)
    cost_metrics: Dict[str, Any] = field(default_factory=dict)
    knowledge_freshness: Dict[str, Any] = field(default_factory=dict)
    knowledge_gaps: List[KnowledgeGap] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "snapshot_id": self.snapshot_id,
            "generated_at": self.generated_at,
            "tenant_coverage": self.tenant_coverage,
            "telemetry_health": self.telemetry_health,
            "parsing_health": self.parsing_health,
            "detection_health": self.detection_health,
            "soar_health": self.soar_health,
            "governance_health": self.governance_health,
            "cost_metrics": self.cost_metrics,
            "knowledge_freshness": self.knowledge_freshness,
            "knowledge_gaps": [g.to_dict() for g in self.knowledge_gaps],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> KnowledgeSnapshot:
        return cls(
            snapshot_id=str(data.get("snapshot_id", "")),
            generated_at=data.get("generated_at", datetime.now(timezone.utc).isoformat()),
            tenant_coverage=data.get("tenant_coverage", {}),
            telemetry_health=data.get("telemetry_health", {}),
            parsing_health=data.get("parsing_health", {}),
            detection_health=data.get("detection_health", {}),
            soar_health=data.get("soar_health", {}),
            governance_health=data.get("governance_health", {}),
            cost_metrics=data.get("cost_metrics", {}),
            knowledge_freshness=data.get("knowledge_freshness", {}),
            knowledge_gaps=[KnowledgeGap.from_dict(g) for g in data.get("knowledge_gaps", [])],
        )


@dataclass
class ShiftBriefing:
    """Operational handover answering: 'What is happening and what changed since previous shift?'"""
    briefing_id: str
    shift_name: str
    window_start: str
    window_end: str
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    requires_attention: List[Dict[str, Any]] = field(default_factory=list)
    changed_since_previous: List[Dict[str, Any]] = field(default_factory=list)
    agent_work_in_progress: List[Dict[str, Any]] = field(default_factory=list)
    no_action_required: List[str] = field(default_factory=list)
    carry_over: List[Dict[str, Any]] = field(default_factory=list)
    summary_narrative: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "briefing_id": self.briefing_id,
            "shift_name": self.shift_name,
            "window_start": self.window_start,
            "window_end": self.window_end,
            "generated_at": self.generated_at,
            "requires_attention": self.requires_attention,
            "changed_since_previous": self.changed_since_previous,
            "agent_work_in_progress": self.agent_work_in_progress,
            "no_action_required": self.no_action_required,
            "carry_over": self.carry_over,
            "summary_narrative": self.summary_narrative,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> ShiftBriefing:
        return cls(
            briefing_id=str(data.get("briefing_id", "")),
            shift_name=str(data.get("shift_name", "Handover")),
            window_start=str(data.get("window_start", "")),
            window_end=str(data.get("window_end", "")),
            generated_at=data.get("generated_at", datetime.now(timezone.utc).isoformat()),
            requires_attention=list(data.get("requires_attention", [])),
            changed_since_previous=list(data.get("changed_since_previous", [])),
            agent_work_in_progress=list(data.get("agent_work_in_progress", [])),
            no_action_required=list(data.get("no_action_required", [])),
            carry_over=list(data.get("carry_over", [])),
            summary_narrative=str(data.get("summary_narrative", "")),
        )
