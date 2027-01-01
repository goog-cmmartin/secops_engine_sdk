"""Small helpers shared by engine mixins."""

from datetime import datetime, timedelta, timezone
from typing import Any, List, Optional, Tuple, Union


def _normalize_case_id(case_id: Union[str, int]) -> str:
    """Normalizes case identifier to string, stripping whitespace and URI/resource prefixes."""
    s = str(case_id).strip()
    return s.split("/")[-1] if "/" in s else s


def _resolve_time_window(
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
    lookback_hours: int = 24,
) -> Tuple[str, str]:
    """Resolves start_time and end_time, defaulting omitted bounds to a UTC lookback window."""
    if start_time is not None and end_time is not None:
        return start_time, end_time
    now = datetime.now(timezone.utc)
    resolved_end = end_time if end_time is not None else now.strftime("%Y-%m-%dT%H:%M:%SZ")
    resolved_start = (
        start_time
        if start_time is not None
        else (now - timedelta(hours=lookback_hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    return resolved_start, resolved_end


def _resolve_case_alert_name(
    alert_name: Optional[str] = None,
    case_id: Optional[Union[str, int]] = None,
    alert_id: Optional[Union[str, int]] = None,
) -> str:
    """Case-alert resource name from either ``alert_name`` or ``case_id`` + numeric ``alert_id``.

    Rejects external SIEM identifiers (``CaseAlertSummary.alert_id``), which cannot
    address an alert, with a message that names the fields to use instead.
    """
    hint = (
        "Use CaseAlertSummary.name (e.g. 'cases/123/caseAlerts/456' or the full "
        "'projects/.../cases/123/caseAlerts/456'), or case_id= and alert_id= with "
        "CaseAlertSummary.case_id / case_alert_id. CaseAlertSummary.alert_id is the external "
        "SIEM identifier and cannot address the alert."
    )
    if alert_name is not None and (case_id is not None or alert_id is not None):
        raise ValueError("Pass either alert_name, or case_id and alert_id, not both.")
    if alert_name is not None:
        name = str(alert_name).strip()
        parts = name.strip("/").split("/")
        if len(parts) >= 4 and parts[-2] == "caseAlerts" and parts[-4] == "cases":
            return name
        raise ValueError(f"alert_name {alert_name!r} is not a case-alert resource name. {hint}")
    if case_id is None or alert_id is None:
        raise ValueError(f"investigate_alert needs alert_name, or case_id and alert_id. {hint}")
    case = _normalize_case_id(case_id)
    alert = str(alert_id).strip().split("/")[-1]
    if not case.isdigit() or not alert.isdigit():
        raise ValueError(
            f"case_id and alert_id must be numeric SOAR IDs (got case_id={case_id!r}, alert_id={alert_id!r}). {hint}"
        )
    return f"cases/{case}/caseAlerts/{alert}"


_FILTER_PRIORITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


def _filter_priorities(values: Any) -> List[str]:
    """Validates case priority filters. Unrecognised values raise instead of being sent
    as UNKNOWN, which the case search API rejects with HTTP 400."""
    out: List[str] = []
    for v in values or []:
        name = str(getattr(v, "value", v)).strip().upper()
        if name not in _FILTER_PRIORITIES:
            raise ValueError(f"Priority filter {v!r} is not a case priority; use one of {', '.join(_FILTER_PRIORITIES)}.")
        out.append(name)
    return out
