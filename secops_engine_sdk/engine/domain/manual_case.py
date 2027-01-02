"""Manual SOAR case creation result (``case.create_manual``)."""

from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass
class ManualCaseResult:
    case_id: str
    title: str
    assigned_user: str
    environment: str
    priority: str
    attached: int = 0
    notes: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)
