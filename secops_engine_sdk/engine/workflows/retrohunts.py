"""Retrohunts: ``rule.retrohunt.run``, ``rule.retrohunt.get`` and ``rule.retrohunt.list``.

Verified on gus-sdl (2027-01-01), public v1:
- ``POST …/rules/{ru_id}/retrohunts`` with ``processInterval`` returns operation
  ``…/operations/oh_<id>``; its metadata names the retrohunt
  ``…/rules/{ru_id}@v_<version>/retrohunts/oh_<id>`` (pinned to the current version).
- A one-hour window finished in about 47 s (DONE, 100%). The operation and
  ``rules/{id}/retrohunts/{oh_id}`` report the same job. v1 has no cancel call.
- A detection the live rule had already made in the window was not duplicated.
- Past retrohunts on rules with alerting on produced detections in the ALERTING state,
  created while the retrohunt ran: retrohunts on alerting rules can raise alerts (and so
  SOAR cases). Observed twice; treated as a risk, hence ``confirm=True`` and a warning.
- Curated rules (``ur_``) have no retrohunt endpoint.
"""

import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from secops_engine_sdk.engine.domain.retrohunts import Retrohunt, RetrohuntResult

_RULE_RE = re.compile(r"(?:^|/rules/)(ru_[0-9a-f-]{36})(?:@[^/]+)?$")
_RH_RE = re.compile(r"(?:^|/)(oh_[0-9a-f-]{36})$")
POLL_S = 10
MAX_WAIT_S = 600
LONG_WINDOW_DAYS = 7
DETECTION_CAP = 1000


def rule_id_of(ref: str) -> str:
    m = _RULE_RE.search(str(ref).strip())
    if not m:
        raise ValueError(f"{ref!r} is not a custom rule ID (ru_<uuid>) or rule resource name; "
                         "curated rules (ur_) cannot be retrohunted.")
    return m.group(1)


def retrohunt_id_of(ref: str) -> str:
    m = _RH_RE.search(str(ref).strip())
    if not m:
        raise ValueError(f"{ref!r} is not a retrohunt or operation ID (oh_<uuid>).")
    return m.group(1)


def _ts(value: Any) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_retrohunt(raw: Dict[str, Any]) -> Retrohunt:
    name = str(raw.get("name") or "")
    version = ""
    m = re.search(r"/rules/([^/]+)/retrohunts/", name)
    if m:
        version = m.group(1)
    pi, ei = raw.get("processInterval") or {}, raw.get("executionInterval") or {}
    return Retrohunt(
        name=name, retrohunt_id=name.rsplit("/", 1)[-1], rule_id=version.split("@", 1)[0],
        rule_version=version if "@" in version else "", state=str(raw.get("state") or ""),
        progress_percentage=raw.get("progressPercentage"),
        process_start=_ts(pi.get("startTime")), process_end=_ts(pi.get("endTime")),
        execution_start=_ts(ei.get("startTime")), execution_end=_ts(ei.get("endTime")), raw=raw)


class RetrohuntWorkflow:
    def __init__(self, adapter: Any, get_deployment: Callable[[str], Any],
                 list_detections: Callable[..., Any], sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic,
                 now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        self.adapter = adapter
        self.get_deployment = get_deployment
        self.list_detections = list_detections
        self.sleep = sleep
        self.clock = clock
        self.now = now

    def _window(self, hours: Optional[float], start: Optional[datetime], end: Optional[datetime],
                warnings: List[str]) -> Tuple[datetime, datetime]:
        if start or end:
            if not (start and end):
                raise ValueError("Pass both start_time and end_time, or hours.")
            if start.tzinfo is None or end.tzinfo is None:
                raise ValueError("start_time and end_time must be timezone-aware.")
        else:
            if hours is None:
                raise ValueError("Pass hours or start_time and end_time.")
            end = self.now()
            start = end - timedelta(hours=float(hours))
        if start >= end:
            raise ValueError("The window must start before it ends.")
        if end > self.now() + timedelta(minutes=5):
            raise ValueError("The window cannot end in the future.")
        if end - start > timedelta(days=LONG_WINDOW_DAYS):
            warnings.append(f"Window longer than {LONG_WINDOW_DAYS} days: the retrohunt may take a long time "
                            "and, on an alerting rule, raise many alerts.")
        return start, end

    def run(self, rule: str, hours: Optional[float] = None, start_time: Optional[datetime] = None,
            end_time: Optional[datetime] = None, confirm: bool = False, wait_s: int = 120) -> RetrohuntResult:
        rid = rule_id_of(rule)
        if not confirm:
            raise ValueError("A retrohunt runs the rule over history and, if the rule alerts, can raise alerts "
                             "and SOAR cases; pass confirm=True.")
        warnings: List[str] = []
        start, end = self._window(hours, start_time, end_time, warnings)
        alerting: Optional[bool] = None
        try:
            alerting = bool(getattr(self.get_deployment(rid), "alerting", None))
        except Exception as exc:  # noqa: BLE001 - recorded, never hidden
            warnings.append(f"Could not read the rule deployment ({type(exc).__name__}: {exc}); alerting unknown.")
        if alerting:
            warnings.append("Alerting is on for this rule: retrohunt detections have been observed as ALERTING, so "
                            "they can raise alerts and SOAR cases. Turn alerting off first to test quietly.")
        op = self.adapter.create_retrohunt(rid, _iso(start), _iso(end))
        meta = op.get("metadata") or {}
        rh_name = str(meta.get("retrohunt") or "")
        if not rh_name:
            raise RuntimeError(f"Retrohunt create returned no retrohunt: {op}")
        rh = parse_retrohunt({"name": rh_name, "processInterval": {"startTime": _iso(start), "endTime": _iso(end)},
                              "state": "RUNNING", "progressPercentage": meta.get("progressPercentage")})
        out = RetrohuntResult(retrohunt=rh, operation=str(op.get("name") or ""), alerting=alerting, warnings=warnings)
        deadline = self.clock() + max(0, min(int(wait_s), MAX_WAIT_S))
        while self.clock() < deadline:
            self.sleep(POLL_S)
            cur = self.get(rid, rh.retrohunt_id, count_detections=False).retrohunt
            cur.rule_version = cur.rule_version or rh.rule_version
            out.retrohunt = cur
            if cur.state and cur.state != "RUNNING":
                break
        if out.retrohunt.state == "DONE":
            self._count(out)
        elif out.retrohunt.state in ("RUNNING", ""):
            out.warnings.append(f"Still running after {wait_s}s; check it with rule.retrohunt.get.")
        return out

    def get(self, rule: str, retrohunt: str, count_detections: bool = True) -> RetrohuntResult:
        rid, oh = rule_id_of(rule), retrohunt_id_of(retrohunt)
        out = RetrohuntResult(retrohunt=parse_retrohunt(self.adapter.get_retrohunt(rid, oh)))
        if count_detections and out.retrohunt.state == "DONE":
            self._count(out)
        return out

    def list(self, rule: str, max_results: int = 50) -> List[Retrohunt]:
        rid = rule_id_of(rule)
        items: List[Retrohunt] = []
        token: Optional[str] = None
        while len(items) < max_results:
            res = self.adapter.list_retrohunts(rid, page_size=min(50, max_results), page_token=token)
            items += [parse_retrohunt(r) for r in res.get("retrohunts") or []]
            token = res.get("nextPageToken")
            if not token:
                break
        return items[:max_results]

    def _count(self, out: RetrohuntResult) -> None:
        rh = out.retrohunt
        if not (rh.process_start and rh.process_end):
            return
        version = rh.rule_version or f"{rh.rule_id}@-"
        try:
            batch = self.list_detections(version, start_time=_iso(rh.process_start), end_time=_iso(rh.process_end),
                                         max_results=DETECTION_CAP)
        except Exception as exc:  # noqa: BLE001 - recorded, never hidden
            out.warnings.append(f"Could not count detections ({type(exc).__name__}: {exc}).")
            return
        dets = list(getattr(batch, "detections", []) or [])
        out.detections_in_window = len(dets)
        out.detections_truncated = bool(getattr(batch, "truncated", False))
        if rh.execution_start:
            new = [d for d in dets if getattr(d, "created_time", None) and d.created_time >= rh.execution_start]
            out.new_detections = len(new)
            out.new_alerting_detections = sum(1 for d in new if str(getattr(d, "alert_state", "")) == "ALERTING")
