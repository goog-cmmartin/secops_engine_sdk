"""Small helpers shared by engine mixins."""

from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple, Union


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
