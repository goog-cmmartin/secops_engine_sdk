"""Caller identity and threat hunts (``:runThreatHunt`` and its long-running operation)."""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

THREAT_HUNT_TARGETS = ("campaign", "actor", "malware", "technique", "tool")


@dataclass
class CallerIdentity:
    """Who is calling, in SIEM and SOAR terms.

    ``soar_user_id`` is the SOAR user GUID: the ``displayName`` of the ``legacySoarUsers``
    record (not the numeric ID in ``soar_user_resource``). It is what case assignment and
    threat hunts expect.
    """

    email: str
    soar_user_id: str
    soar_user_resource: str
    full_name: str = ""
    soc_roles: List[Any] = field(default_factory=list)
    all_environments: Optional[bool] = None
    source: str = ""  # "adc" (verified caller) or "explicit"


@dataclass
class ThreatHuntRun:
    """A started hunt. Hunts take 1-2 hours; poll with ``ti.threat_hunt.get``."""

    operation: str
    state: str
    target_type: str
    target: str
    environment: str
    environment_resource: str
    soar_user_id: str
    start_time: datetime
    end_time: datetime
    case_id: Optional[str] = None
    case_title: str = ""
    notes: List[str] = field(default_factory=list)


@dataclass
class ThreatHuntStatus:
    """A hunt's operation state and its case.

    ``findings`` is ``"running"``, ``"failed"``, ``"no findings"`` (succeeded, case has no
    alerts) or ``"<n> alert(s)"``.
    """

    operation: str
    state: str
    done: bool
    findings: str
    case_id: Optional[str] = None
    case_title: str = ""
    case_status: str = ""
    case_environment: str = ""
    case_resource: str = ""  # the response's case name (a UUID form the cases API does not accept)
    case_create_time: Optional[datetime] = None
    alert_count: Optional[int] = None
    error: Optional[str] = None
    notes: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)
