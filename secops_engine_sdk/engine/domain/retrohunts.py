"""Retrohunts: run a custom rule version over historical data (public v1)."""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional


@dataclass
class Retrohunt:
    """One retrohunt. ``rule_version`` is pinned when it starts (``ru_<uuid>@v_<s>_<ns>``).

    States: RUNNING, DONE, CANCELLED, FAILED. ``process_*`` is the event window searched;
    ``execution_*`` is when the job ran.
    """

    name: str
    retrohunt_id: str
    rule_id: str
    rule_version: str = ""
    state: str = ""
    progress_percentage: Optional[float] = None
    process_start: Optional[datetime] = None
    process_end: Optional[datetime] = None
    execution_start: Optional[datetime] = None
    execution_end: Optional[datetime] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RetrohuntResult:
    """A retrohunt plus, once it is done, the rule version's detections in the window.

    ``new_detections`` counts detections created after the retrohunt started; a detection
    the live rule already made for the same window is not duplicated (observed on gus-sdl).
    ``alerting`` is the rule's alerting setting: with it on, retrohunt detections were
    observed in the ALERTING state, so they can raise alerts and SOAR cases.
    """

    retrohunt: Retrohunt
    operation: str = ""
    alerting: Optional[bool] = None
    detections_in_window: Optional[int] = None
    new_detections: Optional[int] = None
    new_alerting_detections: Optional[int] = None
    detections_truncated: bool = False
    warnings: List[str] = field(default_factory=list)
