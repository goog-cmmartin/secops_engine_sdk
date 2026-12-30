"""SOC issue lifecycle enums shared with engine workflows."""

from __future__ import annotations

from enum import Enum



class IssueLifecycleStatus(str, Enum):
    """Lifecycle states of a SOC work item."""
    OBSERVED = "OBSERVED"
    QUALIFIED = "QUALIFIED"
    AVAILABLE = "AVAILABLE"
    LEASED = "LEASED"
    CLAIMED = "CLAIMED"
    EXECUTING = "EXECUTING"
    VALIDATING = "VALIDATING"
    APPROVED = "APPROVED"
    APPLIED = "APPLIED"
    VERIFIED = "VERIFIED"
    CLOSED = "CLOSED"
    # Failure / escalation states
    BLOCKED = "BLOCKED"
    NEEDS_HUMAN = "NEEDS_HUMAN"
    VALIDATION_FAILED = "VALIDATION_FAILED"
    ROLLED_BACK = "ROLLED_BACK"


class IssueSeverity(str, Enum):
    """Standardized issue severity."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
