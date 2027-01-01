"""Cases, alerts, triage, remediation plans, and Triage agent investigations."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

from typing import Any, Dict, List, Optional, Union
from secops_engine_sdk.engine.domain.common import (
    UniversalBatchMixin,
)


class CaseSearchPrefix(str, Enum):
    """Typed query prefixes accepted by the SOAR case-search `title`/`query` field.

    IMPORTANT SecOps nuance: the `legacyCaseSearchEverything` `title` field is NOT a
    plain title-substring filter -- it is a prefixed query DSL. A bare, unprefixed
    term (e.g. a raw file hash) matches nothing. To search by entity/case/etc., the
    term MUST be prefixed, e.g. `Entity:<sha256>` or `AlertName:<name>`.

    This prefix set is the complete, closed vocabulary as exposed by the SecOps UX;
    the official API documentation does not enumerate additional prefixes.
    """
    CASE_IDS = "CaseIds"
    TICKET_IDS = "TicketIds"
    PORT = "Port"
    ALERT_NAME = "AlertName"
    ENTITY = "Entity"

    def apply(self, value: str) -> str:
        """Renders a prefixed query term, e.g. CaseSearchPrefix.ENTITY.apply(sha) -> 'Entity:<sha>'."""
        return f"{self.value}:{value}"


class CaseStatus(str, Enum):
    OPEN = "OPEN"
    CLOSED = "CLOSED"
    UNKNOWN = "UNKNOWN"


class CasePriority(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    UNKNOWN = "UNKNOWN"


def coerce_case_status(val: Union[CaseStatus, str, None]) -> Optional[CaseStatus]:
    """Coerces a string or CaseStatus into a canonical CaseStatus enum member."""
    if val is None or isinstance(val, CaseStatus):
        return val
    upper = str(val).strip().upper()
    try:
        return CaseStatus[upper]
    except KeyError:
        try:
            return CaseStatus(upper)
        except ValueError:
            return CaseStatus.UNKNOWN


def coerce_case_priority(val: Union[CasePriority, str, None]) -> Optional[CasePriority]:
    """Coerces a string or CasePriority into a canonical CasePriority enum member."""
    if val is None or isinstance(val, CasePriority):
        return val
    upper = str(val).strip().upper()
    try:
        return CasePriority[upper]
    except KeyError:
        try:
            return CasePriority(upper)
        except ValueError:
            return CasePriority.UNKNOWN


@dataclass
class CaseAlertSummary:
    """One alert in a SOAR case.

    ``name`` is the SOAR resource path (``projects/.../cases/<case_id>/caseAlerts/<case_alert_id>``)
    and addresses the alert in SOAR APIs. ``identifier`` (also ``alert_id``) is the external
    SIEM identifier and does not.
    """

    name: str
    identifier: str
    display_name: str
    priority: str
    status: str
    product: Optional[str] = None
    vendor: Optional[str] = None
    event_count: int = 0
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    rule_name: Optional[str] = None
    # SOAR playbook association + runtime status snapshot (surfaced from the
    # case-alert payload; the authoritative per-run instance record is a Tier-2
    # concern -- see get_alert_playbook_status / playbook-instances endpoint).
    attached_playbook_name: Optional[str] = None
    playbook_status: Optional[str] = None
    playbook_run_count: int = 0
    alert_group_identifier: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)
    # Rule ID (``ur_``/``ru_``) from ``sourceRuleIdentifier``; ``rule_name`` is the rule's
    # display name (``ruleGenerator``). Appended last to keep positional construction stable.
    rule_id: Optional[str] = None

    @property
    def alert_id(self) -> str:
        """External alert identifier from the SIEM (``identifier``), e.g. a rule-detection
        key or an alert title. It does NOT address the alert in SOAR APIs: use
        ``name`` (resource path) or ``case_id`` + ``case_alert_id`` for those."""
        return self.identifier or self.name

    @property
    def siem_alert_id(self) -> Optional[str]:
        """SIEM alert ID (``de_<uuid>`` for detections, ``sa_<uuid>`` for SOAR-created alerts).

        Read from the case alert's ``siemAlertId`` (verified live 2026-12-31: present on every
        sampled case alert and equal to the ``_DE_<UUID>__`` part of ``identifier`` for
        detections); falls back to parsing ``identifier``.
        """
        value = (self.raw or {}).get("siemAlertId")
        if isinstance(value, str) and value.strip():
            return value.strip()
        m = re.search(r"(?:^|_)DE_([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})(?:__|$)",
                      self.identifier or "")
        return "de_" + m.group(1).lower() if m else None

    def _name_segment_after(self, collection: str) -> Optional[str]:
        parts = (self.name or "").strip("/").split("/")
        for i, part in enumerate(parts[:-1]):
            if part == collection and parts[i + 1]:
                return parts[i + 1]
        return None

    @property
    def case_id(self) -> Optional[str]:
        """Numeric SOAR case ID parsed from ``name`` (``.../cases/<case_id>/caseAlerts/...``)."""
        return self._name_segment_after("cases")

    @property
    def case_alert_id(self) -> Optional[str]:
        """Numeric SOAR case-alert ID parsed from ``name`` (``.../caseAlerts/<case_alert_id>``).

        Pass this (with ``case_id``) to ``investigate_alert``, ``update_case_alert`` and
        ``set_case_alert_priority``; ``alert_id`` is the external SIEM identifier."""
        return self._name_segment_after("caseAlerts")

    @property
    def has_playbook(self) -> bool:
        """True if a playbook is attached to this alert."""
        return bool(self.attached_playbook_name)

    @property
    def severity(self) -> str:
        return self.priority

    @property
    def alert_type(self) -> str:
        return self.product or self.vendor or "ALERT"

    @property
    def created_time(self) -> Optional[datetime]:
        return self.start_time


@dataclass
class AlertPlaybookStatus:
    """Playbook association + status snapshot for a single alert within a case.

    Tier-1 model: values are surfaced directly from the case-alert payload. The
    ``status`` here is the alert-level snapshot (``playbookStatus``); it is not the
    authoritative per-run instance record (that is a Tier-2 concern keyed by
    ``alert_group_identifier``).
    """
    case_id: str
    alert_id: str
    alert_display_name: str
    attached_playbook_name: Optional[str] = None
    status: Optional[str] = None
    run_count: int = 0
    alert_group_identifier: Optional[str] = None

    @property
    def has_playbook(self) -> bool:
        return bool(self.attached_playbook_name)


@dataclass
class InvolvedEntitySummary:
    identifier: str
    display_name: str
    entity_type: Optional[str] = None
    role: Optional[str] = None
    is_suspicious: bool = False
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CaseCommentRecord:
    name: str
    comment: str
    author: Optional[str] = None
    author_name: Optional[str] = None
    create_time: Optional[datetime] = None
    is_deleted: bool = False
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def created_time(self) -> Optional[datetime]:
        return self.create_time


@dataclass
class CaseWallRecord:
    case_id: str
    activity_id: str
    activity_type: str
    activity_kind: str
    creator_user_id: Optional[str] = None
    create_time: Optional[datetime] = None
    update_time: Optional[datetime] = None
    alert_identifier: Optional[str] = None
    description: str = ""
    details: Dict[str, Any] = field(default_factory=dict)
    favorite: bool = False
    name: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def created_time(self) -> Optional[datetime]:
        return self.create_time


@dataclass
class CaseWallResult:
    case_id: str
    records: List[CaseWallRecord] = field(default_factory=list)
    total_size: int = 0
    next_page_token: Optional[str] = None
    provenance: Dict[str, Any] = field(default_factory=dict)

    @property
    def count(self) -> int:
        return len(self.records)


@dataclass
class CaseEvidenceItem:
    evidence_type: str
    evidence_id: str
    attach_time: Optional[datetime] = None
    attacher: Optional[str] = None
    source_evidence_id: Optional[str] = None
    source_evidence_type: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CaseEvidenceBatchResult:
    case_id: str
    action: str
    evidence_items: List[CaseEvidenceItem] = field(default_factory=list)
    total_count: int = 0
    provenance: Dict[str, Any] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CaseDetectionCorrelationResult:
    case_id: str
    lookback_hours: int
    entities_searched: List[Dict[str, Any]] = field(default_factory=list)
    query_used: str = ""
    detections_found: List[Dict[str, Any]] = field(default_factory=list)
    events_found: List[Dict[str, Any]] = field(default_factory=list)
    attached_evidences: List[CaseEvidenceItem] = field(default_factory=list)
    attached_entities: List[Dict[str, Any]] = field(default_factory=list)
    comment_id: Optional[str] = None
    provenance: Dict[str, Any] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CaseInvestigation:
    case_id: str
    name: str
    display_name: str
    status: CaseStatus
    priority: CasePriority
    stage: str
    create_time: Optional[datetime]
    update_time: Optional[datetime]
    assignee: Optional[str]
    alert_count: int
    alerts: List[CaseAlertSummary] = field(default_factory=list)
    entities: List[InvolvedEntitySummary] = field(default_factory=list)
    comments: List[CaseCommentRecord] = field(default_factory=list)
    provenance: Dict[str, Any] = field(default_factory=dict)
    raw_case: Dict[str, Any] = field(default_factory=dict)

    @property
    def id(self) -> str:
        return self.case_id

    @property
    def title(self) -> str:
        return self.display_name or self.name

    @property
    def created_time(self) -> Optional[datetime]:
        return self.create_time

    @property
    def updated_time(self) -> Optional[datetime]:
        return self.update_time

    @property
    def involved_entities(self) -> List[InvolvedEntitySummary]:
        return self.entities

    @property
    def environment(self) -> str:
        return str(self.raw_case.get("environment", ""))

    @property
    def description(self) -> str:
        return str(self.raw_case.get("description", ""))

    @property
    def is_incident(self) -> bool:
        return bool(
            self.raw_case.get("isIncident", False)
            or self.raw_case.get("is_incident", False)
            or str(self.stage).lower() == "incident"
        )


@dataclass
class AlertInvestigation:
    """A case alert with its entities and, when requested, the detection's UDM events.

    Each ``associated_events`` item is a ``UDMEvent`` holding ``{"label", "id", "event"}``:
    ``label`` is the rule's event variable, ``id`` the event reference and ``event`` the
    enriched UDM event. Because ``UDMEvent`` reads through the ``event`` key, both
    ``item["event"]["metadata"]`` and ``item["metadata"]`` work, as do ``item.event_type``,
    ``item.timestamp`` and ``item.get_field("principal.hostname")``.
    """
    alert_name: str
    case_id: str
    display_name: str
    priority: str
    status: str
    rule_name: Optional[str]
    rule_id: Optional[str]
    risk_score: Optional[int]
    detection_time: Optional[datetime]
    product: Optional[str]
    vendor: Optional[str]
    event_count: int
    entities: List[InvolvedEntitySummary] = field(default_factory=list)
    associated_events: List[Dict[str, Any]] = field(default_factory=list)
    provenance: Dict[str, Any] = field(default_factory=dict)
    raw_alert: Dict[str, Any] = field(default_factory=dict)
    siem_alert_id: Optional[str] = None
    events_error: Optional[str] = None

    @property
    def alert_id(self) -> str:
        """Alias for alert_name / resource identifier."""
        return self.alert_name

    @property
    def id(self) -> str:
        """Alias for alert_name / resource identifier."""
        return self.alert_name


@dataclass
class CaseSearchQuery:
    query_text: str = ""
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    tags: List[str] = field(default_factory=list)
    priorities: List[str] = field(default_factory=list)
    stages: List[str] = field(default_factory=list)
    environments: List[str] = field(default_factory=list)
    assigned_users: List[str] = field(default_factory=list)
    is_important: Optional[bool] = None
    page_size: int = 50
    page_number: int = 0


@dataclass
class CaseSearchResultItem:
    case_id: str
    title: str
    create_time: Optional[datetime]
    priority: CasePriority
    stage: str
    tags: List[str] = field(default_factory=list)
    products: List[str] = field(default_factory=list)
    user_assigned: Optional[str] = None
    is_important: bool = False
    is_incident: bool = False
    is_closed: bool = False
    alerts_count: int = 0
    environment: str = ""
    ticket_ids: List[str] = field(default_factory=list)
    ports: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def alert_count(self) -> int:
        """Alias of ``alerts_count``, matching ``CaseListItem`` and ``CaseInvestigation``."""
        return self.alerts_count

    @property
    def display_name(self) -> str:
        """Alias of ``title``, matching ``CaseListItem`` and ``CaseInvestigation``."""
        return self.title


@dataclass
class CaseSearchBatch(UniversalBatchMixin):
    results: List[CaseSearchResultItem]
    total_count: int
    page_size: int
    page_number: int
    provenance: Dict[str, Any] = field(default_factory=dict)

    @property
    def items(self) -> List[CaseSearchResultItem]:
        """Uniform alias for batch results across all engine domains."""
        return self.results


@dataclass
class CaseListItem:
    """One case from the native ``.../instances/{id}/cases`` collection (``case.list``).

    Field mapping (verified live, see
    ``discovery/observations/04_case_list_native_collection.md``):
    ``name`` -> ``case_id`` (last path segment), ``displayName`` -> ``display_name``,
    ``createTime``/``updateTime`` (epoch-millis strings) -> UTC datetimes,
    ``priority`` (``PRIORITY_*``) -> :class:`CasePriority`, ``status``
    (``OPENED``/``CLOSED``) -> :class:`CaseStatus` plus the raw string in
    ``raw_status``, ``important``/``incident`` -> ``is_important``/``is_incident``.
    """
    case_id: str
    name: str
    display_name: str
    create_time: Optional[datetime]
    update_time: Optional[datetime]
    priority: CasePriority
    status: CaseStatus
    raw_priority: str = ""
    raw_status: str = ""
    stage: str = ""
    environment: str = ""
    assignee: Optional[str] = None
    alert_count: int = 0
    is_important: bool = False
    is_incident: bool = False
    description: str = ""
    case_type: str = ""
    workflow_status: str = ""
    source: str = ""
    last_modifying_user_id: Optional[str] = None
    involved_suspicious_entity: bool = False
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def id(self) -> str:
        return self.case_id

    @property
    def title(self) -> str:
        return self.display_name

    @property
    def is_closed(self) -> bool:
        return self.status == CaseStatus.CLOSED


@dataclass
class CaseListBatch(UniversalBatchMixin):
    """Result of ``case.list``: cases plus server ``totalSize`` and paging cursor.

    ``total_count`` is the server-reported ``totalSize`` for the filter (all
    matching cases), which can exceed ``len(cases)`` when ``max_results`` capped
    the fetch. ``next_page_token`` is non-empty when more pages remain.
    """
    cases: List[CaseListItem]
    total_count: int
    next_page_token: Optional[str] = None
    provenance: Dict[str, Any] = field(default_factory=dict)

    @property
    def items(self) -> List[CaseListItem]:
        """Uniform alias for batch results across all engine domains."""
        return self.cases

    @property
    def truncated(self) -> bool:
        """True when more matching cases exist than were fetched."""
        return bool(self.next_page_token)


class TriageVerdict(str, Enum):
    CRITICAL_ESCALATION = "CRITICAL_ESCALATION"
    HIGH_PRIORITY_INVESTIGATION = "HIGH_PRIORITY_INVESTIGATION"
    CONTAINMENT_REQUIRED = "CONTAINMENT_REQUIRED"
    NOVEL_DETECTION = "NOVEL_DETECTION"
    REPEAT_RESOLVED_DUPLICATE = "REPEAT_RESOLVED_DUPLICATE"
    REPEAT_ACTIVE_CAMPAIGN = "REPEAT_ACTIVE_CAMPAIGN"
    STANDARD_TRIAGE = "STANDARD_TRIAGE"
    CLOSED_NO_ACTION = "CLOSED_NO_ACTION"
    INFORMATIONAL = "INFORMATIONAL"
    LIKELY_FALSE_POSITIVE = "LIKELY_FALSE_POSITIVE"


@dataclass
class EntityPrecedentItem:
    """Historical case correlation for a single entity indicator."""
    entity_identifier: str
    entity_type: Optional[str] = None
    prior_case_count: int = 0
    recent_case_ids: List[str] = field(default_factory=list)
    active_incident_count: int = 0
    is_frequent: bool = False
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CasePrecedentSummary:
    """Historical case precedent correlation across title and involved entities."""
    target_case_id: str
    title_query: str = ""
    title_prior_case_count: int = 0
    title_prior_case_ids: List[str] = field(default_factory=list)
    title_closed_count: int = 0
    title_incident_count: int = 0
    entity_precedents: List[EntityPrecedentItem] = field(default_factory=list)
    total_entity_matches: int = 0
    is_novel: bool = False
    is_repeat: bool = False
    repeat_case_ids: List[str] = field(default_factory=list)
    precedent_notes: List[str] = field(default_factory=list)
    precedents_complete: bool = True
    precedent_errors: Dict[str, str] = field(default_factory=dict)
    # Entities searched for precedents and why others were not (type, noisy, over_limit).
    entities_searched_count: int = 0
    entities_skipped: Dict[str, int] = field(default_factory=dict)


@dataclass
class CaseTimelineEvent:
    """A chronological event or milestone within a case's investigation lifecycle."""
    timestamp: Optional[datetime]
    event_type: str  # "CASE_CREATED", "ALERT", "PLAYBOOK", "COMMENT", "CASE_UPDATED"
    title: str
    description: str
    source_id: Optional[str] = None
    severity: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CaseTimeline:
    """A chronologically sorted sequence of events and milestones associated with a case."""
    case_id: str
    events: List[CaseTimelineEvent] = field(default_factory=list)
    earliest_time: Optional[datetime] = None
    latest_time: Optional[datetime] = None
    provenance: Dict[str, Any] = field(default_factory=dict)

    @property
    def event_count(self) -> int:
        return len(self.events)


@dataclass
class AlertTinaVerdict:
    """Latest Gemini investigation (TINA) verdict for one case alert, as used by triage.

    ``verdict`` and ``confidence`` are None when the alert has no investigation; ``error``
    is set when the lookup failed (the alert has no SIEM ID, or the API call failed).
    """
    case_alert_id: Optional[str]
    siem_alert_id: Optional[str] = None
    verdict: Optional[str] = None
    confidence: Optional[str] = None
    summary: str = ""
    investigation_name: Optional[str] = None
    error: Optional[str] = None


@dataclass
class CaseTriageAssessment:
    case_id: str
    title: str
    priority: CasePriority
    status: CaseStatus
    stage: str
    is_closed: bool = False
    is_incident: bool = False
    alert_count: int = 0
    highest_alert_priority: str = "UNKNOWN"
    suspicious_entity_count: int = 0
    suspicious_entities: List[str] = field(default_factory=list)
    comment_count: int = 0
    latest_comment: Optional[str] = None
    triage_verdict: TriageVerdict = TriageVerdict.STANDARD_TRIAGE
    triage_summary: str = ""
    recommended_actions: List[str] = field(default_factory=list)
    suggested_agent_prompt: str = ""
    assigned_user: Optional[str] = None
    create_time: Optional[datetime] = None
    update_time: Optional[datetime] = None
    environment: str = ""
    tags: List[str] = field(default_factory=list)
    raw_case: Dict[str, Any] = field(default_factory=dict)
    investigation: Optional[CaseInvestigation] = None
    gemini_summary: Optional[CaseSummary] = None
    precedent_summary: Optional[CasePrecedentSummary] = None
    is_novel: bool = False
    is_repeat: bool = False
    prior_case_count: int = 0
    suggested_stage_transition: Optional[str] = None
    alert_playbook_statuses: List[AlertPlaybookStatus] = field(default_factory=list)
    timeline: Optional[CaseTimeline] = None
    # Latest Gemini investigation per alert (empty when include_tina=False).
    tina_verdicts: List[AlertTinaVerdict] = field(default_factory=list)
    # Requested writes that did not happen: {"stage_update": reason, "comment": reason}.
    write_errors: Dict[str, str] = field(default_factory=dict)

    @property
    def verdict(self) -> TriageVerdict:
        """Alias for triage_verdict."""
        return self.triage_verdict

    @property
    def summary(self) -> str:
        """Alias for triage_summary."""
        return self.triage_summary

    @property
    def id(self) -> str:
        """Alias for case_id."""
        return self.case_id

    @property
    def display_name(self) -> str:
        """Alias of ``title``, matching ``CaseListItem`` and ``CaseInvestigation``."""
        return self.title


@dataclass
class CaseTriageBatch(UniversalBatchMixin):
    results: List[CaseTriageAssessment]
    total_cases_analyzed: int = 0
    open_cases_count: int = 0
    closed_cases_count: int = 0
    critical_high_count: int = 0
    provenance: Dict[str, Any] = field(default_factory=dict)

    @property
    def items(self) -> List[CaseTriageAssessment]:
        """Uniform alias for batch results across all engine domains."""
        return self.results


@dataclass
class CaseAiInvestigationResult:
    """Represents the findings and escalation state of an autonomous AI case investigation."""
    case_id: str
    summary_state: str
    summary_text: Optional[str] = None
    extracted_ips: List[str] = field(default_factory=list)
    extracted_users: List[str] = field(default_factory=list)
    extracted_hashes: List[str] = field(default_factory=list)
    hunt_results: Dict[str, int] = field(default_factory=dict)
    hunt_errors: Dict[str, str] = field(default_factory=dict)
    primary_alert_id: Optional[str] = None
    incident_marked: bool = False
    alert_escalated: bool = False
    comment_posted: bool = False
    audit_comment: Optional[str] = None
    dry_run: bool = False
    investigation: Optional[CaseInvestigation] = None
    provenance: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CaseUpdateResult:
    """Result of updating a Google SecOps case."""
    case_id: str
    name: str
    assignee: Optional[str] = None
    stage: Optional[str] = None
    incident: Optional[bool] = None
    priority: Optional[str] = None
    status: Optional[str] = None
    display_name: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class CaseStatusSnapshot:
    """A case's state read back after a close or reopen."""
    case_id: str
    status: Optional[str] = None
    stage: Optional[str] = None
    assignee: Optional[str] = None
    workflow_status: Optional[str] = None
    alert_status_counts: Dict[str, int] = field(default_factory=dict)


@dataclass
class CaseClosureResult:
    """Outcome of closing or reopening cases.

    ``changed_case_ids`` were sent to the API; ``skipped`` maps case IDs that were
    already in the target state to the reason. ``cases`` holds each requested case's
    state read back afterwards.
    """
    action: str
    requested_case_ids: List[str]
    changed_case_ids: List[str] = field(default_factory=list)
    skipped: Dict[str, str] = field(default_factory=dict)
    close_reason: Optional[str] = None
    root_cause: Optional[str] = None
    comment: Optional[str] = None
    cases: List[CaseStatusSnapshot] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """JSON-safe form."""
        return {
            "action": self.action, "requested_case_ids": list(self.requested_case_ids),
            "changed_case_ids": list(self.changed_case_ids), "skipped": dict(self.skipped),
            "close_reason": self.close_reason, "root_cause": self.root_cause, "comment": self.comment,
            "cases": [{"case_id": c.case_id, "status": c.status, "stage": c.stage, "assignee": c.assignee,
                       "workflow_status": c.workflow_status, "alert_status_counts": dict(c.alert_status_counts)}
                      for c in self.cases],
            "warnings": list(self.warnings),
        }


@dataclass
class CaseAlertUpdateResult:
    """Result of updating a Google SecOps case alert."""
    alert_name: str
    case_id: str
    alert_id: str
    priority: Optional[str] = None
    status: Optional[str] = None
    display_name: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class CaseAlertRecommendationJob:
    """Async generation job handle for a Gemini AI Case Alert Recommendation."""
    case_id: str
    alert_id: str
    recommendation_id: str
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CaseAlertRecommendation:
    """Gemini AI Case Alert Recommendation result and diagnostics."""
    case_id: str
    recommendation_id: str
    state: str = "UNSPECIFIED"
    recommendation: Optional[str] = None
    alert_identifier_to_case_id: Dict[str, int] = field(default_factory=dict)
    marketplace_actions_triggered_manually: List[str] = field(default_factory=list)
    status_message: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)
    fetched_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def status(self) -> str:
        """Alias for state."""
        return self.state

    @property
    def id(self) -> str:
        """Alias for recommendation_id."""
        return self.recommendation_id


@dataclass
class CaseSummary:
    """Gemini AI Case Summary containing high-level overview, reasons, and recommended next steps."""
    case_id: str
    state: str = "SUMMARY_STATE_UNSPECIFIED"
    summary: Optional[str] = None
    reasons: List[str] = field(default_factory=list)
    next_steps: List[str] = field(default_factory=list)
    markdown_results: Optional[Dict[str, Any]] = None
    update_time: Optional[datetime] = None
    raw: Dict[str, Any] = field(default_factory=dict)
    fetched_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def status(self) -> str:
        """Alias for state."""
        return self.state


@dataclass
class RemediationAction:
    """An action within an AI-generated agentic response/remediation plan."""
    name: str
    action_id: str
    integration_id: Optional[str] = None
    integration_instance: Optional[str] = None
    display_name: Optional[str] = None
    type: Optional[str] = None
    creator: Optional[str] = None
    action_reasoning: Optional[str] = None
    parameters: Dict[str, Any] = field(default_factory=dict)
    target_entities: List[Dict[str, Any]] = field(default_factory=list)
    additional_data: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    raw: Dict[str, Any] = field(default_factory=dict)
    # Integration-instance status (set by list_remediation_plan_actions; None when not
    # requested, or when the action references no instance).
    instance_found: Optional[bool] = None
    instance_configured: Optional[bool] = None
    instance_environment: Optional[str] = None
    instance_display_name: Optional[str] = None
    # True when the referenced instance exists and the instances API reports it configured.
    # Not a guarantee the action runs: live (2026-12-31), instances reported configured for
    # the case's environment still failed with "Integration ... is not configured for the
    # environment". Check last_execution_state / last_execution_message for real outcomes.
    runnable: Optional[bool] = None
    # Latest execution of this action (set by list_remediation_plan_actions; None when not
    # requested or never run).
    last_execution_state: Optional[str] = None
    last_execution_message: Optional[str] = None

    @property
    def status(self) -> Optional[str]:
        """Plan-side action status from ``additionalData.action_status`` (e.g. ``"Planned"``)."""
        val = (self.additional_data or {}).get("action_status")
        return str(val) if val is not None else None

    @property
    def final_risk_score(self) -> Optional[str]:
        """REMa impact analysis ``final_risk_score`` (e.g. ``"Low"``, ``"Unknown"``)."""
        impact = (self.metadata or {}).get("impact_analysis")
        val = impact.get("final_risk_score") if isinstance(impact, dict) else None
        return str(val) if val is not None else None

    @property
    def target_entity_details(self) -> List[Dict[str, Any]]:
        """Targets with type and REMa reasoning (``additionalData.target_entities_details``)."""
        details = (self.additional_data or {}).get("target_entities_details")
        return [d for d in details if isinstance(d, dict)] if isinstance(details, list) else []


@dataclass
class RemediationPlan:
    """An AI-generated agentic response/remediation plan for a case alert."""
    name: str
    plan_id: str
    alert_name: Optional[str] = None
    case_id: Optional[int] = None
    alert_id: Optional[str] = None
    siem_alert_id: Optional[str] = None
    agent_session_id: Optional[str] = None
    state: str = "REMEDIATION_PLAN_STATE_UNSPECIFIED"
    trigger_type: Optional[str] = None
    status_details: Optional[str] = None
    agent_classified_use_case: Optional[str] = None
    plan_data: Dict[str, Any] = field(default_factory=dict)
    planning_summary: Optional[str] = None
    usage_metadata: Dict[str, Any] = field(default_factory=dict)
    involved_entities: List[Dict[str, Any]] = field(default_factory=list)
    actions: List[RemediationAction] = field(default_factory=list)
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    raw: Dict[str, Any] = field(default_factory=dict)
    latest_execution: Optional["RemediationPlanExecution"] = None

    @property
    def id(self) -> str:
        return self.plan_id


@dataclass
class RemediationPlanExecution:
    """Summary of one run of a remediation plan (``latestExecution``)."""
    state: Optional[str] = None
    actions_count: Optional[int] = None
    pending_action_count: Optional[int] = None
    success_actions_count: Optional[int] = None
    failure_actions_count: Optional[int] = None
    summary: Optional[str] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RemediationActionExecution:
    """One execution record of a remediation plan action."""
    name: str
    execution_id: str
    action_id: str
    plan_execution_id: Optional[str] = None
    state: Optional[str] = None
    message: Optional[str] = None
    result_status: Optional[int] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RemediationPlanGenerateResult:
    """Outcome of asking the Remediation Agent for a plan.

    ``started_new`` is False when the platform returned the alert's existing active plan.
    """
    alert_id: str
    plan: RemediationPlan
    started_new: bool
    waited: bool = False
    timed_out: bool = False
    warnings: List[str] = field(default_factory=list)


@dataclass
class RemediationExecuteResult:
    """Outcome of running (or adding and running) remediation plan actions."""
    plan_id: str
    action_ids: List[str] = field(default_factory=list)
    added_actions: List[RemediationAction] = field(default_factory=list)
    execution: Optional[RemediationPlanExecution] = None
    action_executions: List[RemediationActionExecution] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


@dataclass
class RemediationPlanBatch:
    """Batch list of AI-generated remediation plans."""
    plans: List[RemediationPlan] = field(default_factory=list)
    total_size: int = 0
    next_page_token: Optional[str] = None
    case_id: Optional[int] = None
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    warnings: List[str] = field(default_factory=list)

    def __iter__(self):
        return iter(self.plans)

    def __len__(self) -> int:
        return len(self.plans)

    def __getitem__(self, index: int) -> RemediationPlan:
        return self.plans[index]


@dataclass
class RemediationPlanActionBatch(UniversalBatchMixin):
    """Actions of one remediation plan (ListRemediationPlanActions), with plan context."""

    _items_field = "actions"
    actions: List[RemediationAction]
    plan_id: str
    plan_name: str = ""
    plan_state: str = "REMEDIATION_PLAN_STATE_UNSPECIFIED"
    status_details: Optional[str] = None
    case_id: Optional[int] = None
    alert_id: Optional[str] = None
    siem_alert_id: Optional[str] = None
    alert_name: Optional[str] = None
    instance_status_included: bool = True
    provenance: Dict[str, Any] = field(default_factory=dict)
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


# Ergonomic Aliases
AgenticResponseAction = RemediationAction


AgenticResponsePlan = RemediationPlan


AgenticResponsePlanBatch = RemediationPlanBatch


# ==============================================================================
# Gemini Triage & Investigation Agent (TINA) Domain Models
# ==============================================================================

class TinaVerdict(str, Enum):
    """Verdict classification of a Gemini TINA investigation."""
    TRUE_POSITIVE = "TRUE_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    BENIGN = "BENIGN"
    INCONCLUSIVE = "INCONCLUSIVE"
    UNSPECIFIED = "UNSPECIFIED"


class TinaConfidence(str, Enum):
    """Confidence level assigned by the Gemini Triage & Investigation Agent."""
    HIGH_CONFIDENCE = "HIGH_CONFIDENCE"
    LOW_CONFIDENCE = "LOW_CONFIDENCE"
    MEDIUM_CONFIDENCE = "MEDIUM_CONFIDENCE"
    UNSPECIFIED = "UNSPECIFIED"


@dataclass
class TinaStepSourceMetadata:
    """Telemetry search and query metadata executed during an investigation step."""
    source_type: Optional[str] = None
    query_code: Optional[str] = None
    time_range_start: Optional[datetime] = None
    time_range_end: Optional[datetime] = None
    unique_results_count: Optional[int] = None
    total_results_count: Optional[int] = None
    operation: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class TinaInvestigationStep:
    """An individual autonomous reasoning and search step executed by TINA."""
    name: str
    step_id: str
    analysis_summary: str
    description: str
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    source_metadata: Optional[TinaStepSourceMetadata] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class TinaNextStep:
    """Recommended follow-up analyst or automated action."""
    title: str
    step_type: str  # SEARCHABLE or MANUAL
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class TinaInvestigation:
    """Complete Gemini Triage & Investigation Agent (TINA) investigation report."""
    name: str
    id: str
    display_name: str
    verdict: Optional[str] = None
    summary: str = ""
    status: Optional[str] = None
    confidence: Optional[str] = None
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    notebook: Optional[str] = None
    trigger_type: Optional[str] = None
    publish_time: Optional[datetime] = None
    update_time: Optional[datetime] = None
    next_steps: List[TinaNextStep] = field(default_factory=list)
    investigation_steps: List[TinaInvestigationStep] = field(default_factory=list)
    alert_ids: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class TinaTriggerResult:
    """Outcome of triggering a Triage Agent investigation.

    ``investigation`` is the new investigation (final state when waited for).
    ``previous_*`` describe the alert's latest investigation before the trigger.
    """
    alert_id: str
    investigation: TinaInvestigation
    previous_investigation_id: Optional[str] = None
    previous_verdict: Optional[str] = None
    previous_end_time: Optional[datetime] = None
    waited: bool = False
    timed_out: bool = False
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """JSON-safe summary (the investigation's raw payload and steps are omitted)."""
        inv = self.investigation

        def _ts(value: Optional[datetime]) -> Optional[str]:
            return value.isoformat() if value else None

        return {
            "alert_id": self.alert_id,
            "investigation": {
                "id": inv.id, "name": inv.name, "status": inv.status, "verdict": inv.verdict,
                "confidence": inv.confidence, "trigger_type": inv.trigger_type,
                "start_time": _ts(inv.start_time), "end_time": _ts(inv.end_time),
                "summary": inv.summary,
            },
            "previous_investigation_id": self.previous_investigation_id,
            "previous_verdict": self.previous_verdict,
            "previous_end_time": _ts(self.previous_end_time),
            "waited": self.waited,
            "timed_out": self.timed_out,
            "warnings": list(self.warnings),
        }


@dataclass
class EnrichmentActionParameter:
    """A parameter of an enrichment action."""
    name: str
    type: Optional[str] = None
    description: Optional[str] = None
    mandatory: bool = False
    default_value: Optional[str] = None
    optional_values: Optional[str] = None


@dataclass
class EnrichmentAction:
    """An enrichment action available for a SIEM alert.

    ``entity_types`` is ``None`` for actions that take no target entities.
    """
    integration: str
    integration_instance: str
    display_name: str
    integration_display_name: Optional[str] = None
    short_description: Optional[str] = None
    description: Optional[str] = None
    entity_types: Optional[List[str]] = None
    parameters: List[EnrichmentActionParameter] = field(default_factory=list)


@dataclass
class EnrichmentCatalog:
    """Enrichment actions configured for a SIEM alert's environment."""
    alert_id: str
    actions: List[EnrichmentAction] = field(default_factory=list)

    def find(self, integration: str, action: str) -> Optional[EnrichmentAction]:
        """Returns the action matching integration and display name (case-insensitive)."""
        for a in self.actions:
            if a.integration.lower() == integration.strip().lower() and \
                    a.display_name.lower() == action.strip().lower():
                return a
        return None


@dataclass
class EnrichmentActionResult:
    """Result of one enrichment action run.

    ``result_json`` is the parsed result when it is valid JSON. The platform cuts
    ``resultJson`` at 100,000 characters; then ``result_json`` is ``None``,
    ``result_json_truncated`` is ``True`` and the text stays in ``result_json_raw``.
    """
    integration: str
    action: str
    status: Optional[str] = None
    entity_id: Optional[str] = None
    message: Optional[str] = None
    result_value: Optional[str] = None
    result_json: Optional[Any] = None
    result_json_raw: Optional[str] = None
    result_json_truncated: bool = False
    entities_delta: Optional[Any] = None
    action_result_id: Optional[str] = None
    execution_time_seconds: Optional[float] = None


@dataclass
class EnrichmentRunResult:
    """Outcome of running enrichment actions on a SIEM alert."""
    alert_id: str
    results: List[EnrichmentActionResult] = field(default_factory=list)
    execution_time_seconds: Optional[float] = None
    warnings: List[str] = field(default_factory=list)

    @property
    def faulted(self) -> List[EnrichmentActionResult]:
        """Results whose status is not COMPLETED."""
        return [r for r in self.results if r.status != "COMPLETED"]

    def to_dict(self, include_result_json: bool = False) -> Dict[str, Any]:
        """JSON-safe summary; result JSON is left out unless asked for."""
        rows = []
        for r in self.results:
            row: Dict[str, Any] = {"integration": r.integration, "action": r.action, "status": r.status,
                                   "entity_id": r.entity_id, "message": r.message, "result_value": r.result_value,
                                   "result_json_truncated": r.result_json_truncated,
                                   "action_result_id": r.action_result_id,
                                   "execution_time_seconds": r.execution_time_seconds}
            if include_result_json:
                row["result_json"] = r.result_json if r.result_json is not None else r.result_json_raw
            rows.append(row)
        return {"alert_id": self.alert_id, "execution_time_seconds": self.execution_time_seconds,
                "results": rows, "warnings": list(self.warnings)}


@dataclass
class TinaInvestigationBatch:
    """Paginated collection of Gemini TINA investigations."""
    investigations: List[TinaInvestigation] = field(default_factory=list)
    total_count: int = 0
    next_page_token: Optional[str] = None
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __iter__(self):
        return iter(self.investigations)

    def __len__(self) -> int:
        return len(self.investigations)

    def __getitem__(self, index: int) -> TinaInvestigation:
        return self.investigations[index]
