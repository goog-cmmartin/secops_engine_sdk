"""Incident scope: what the identities in a case touched, built on identity resolution."""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

from secops_engine_sdk.engine.domain.identity import IdentityGroup


@dataclass
class ScopeFootprint:
    """One identity's activity with one counterpart (a host for a user, a user for a host).

    ``counterpart`` is normalised (lower case); ``observed_forms`` keeps the spellings seen
    in telemetry. ``in_case`` is False when the counterpart matches no identity of the case:
    those are the expansion leads.
    """

    identity: str
    identity_kind: str
    identity_label: str
    counterpart_kind: str
    counterpart: str
    observed_forms: List[str] = field(default_factory=list)
    event_count: int = 0
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    via: List[str] = field(default_factory=list)
    in_case: bool = True


@dataclass
class IncidentScope:
    """Blast radius of a case from its resolved identities (``incident.scope``)."""

    case_id: str
    window_start: Optional[str] = None
    window_end: Optional[str] = None
    identities: List[IdentityGroup] = field(default_factory=list)
    footprints: List[ScopeFootprint] = field(default_factory=list)
    affected_users: List[str] = field(default_factory=list)
    affected_hosts: List[str] = field(default_factory=list)
    # Counterparts seen in telemetry that are not identities of the case.
    new_users: List[str] = field(default_factory=list)
    new_hosts: List[str] = field(default_factory=list)
    # Open cases sharing identities, most shared identities first.
    related_open_cases: List[Dict[str, Any]] = field(default_factory=list)
    # Alerts whose playbook is waiting on a person or still running.
    pending_playbooks: List[Dict[str, Any]] = field(default_factory=list)
    skipped_entities: Dict[str, str] = field(default_factory=dict)
    queries_run: int = 0
    query_errors: Dict[str, str] = field(default_factory=dict)
    truncated_queries: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    duration_s: float = 0.0
