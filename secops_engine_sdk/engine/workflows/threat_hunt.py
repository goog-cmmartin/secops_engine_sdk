"""Threat hunts: ``ti.threat_hunt.run`` and ``ti.threat_hunt.get``.

Verified on gus-sdl (2027-01-01):
- ``POST v1alpha/projects/<number>/.../instances/<id>:runThreatHunt`` with ``interval``, one
  target (``campaign`` alias such as ``CAMP.26.273``, ``actor``, ``malware``, ``technique`` or
  ``tool``), ``environment`` (environment resource) and ``legacySoarUser`` (resource whose last
  segment is the SOAR user GUID). Without an environment: 400; without the user: 500.
- It returns operation ``th-<n>`` and creates case ``<n>`` ("Threat Hunt for Campaign ...")
  at once. The case ID is read from the operation ID and checked against the case title; it
  is not taken on trust.
- The operation runs 1-2 hours (th-28856: up to about 64 minutes), then ends SUCCEEDED with
  ``response.threatHuntCase`` (a UUID case name the cases API rejects, environment, status).
  A hunt that finds nothing succeeds with an empty case.

The SDK does not wait for the hunt: ``run`` returns once the case exists; poll ``get``.
"""

import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, List, Optional, Tuple

from secops_engine_sdk.engine.domain.threat_hunt import THREAT_HUNT_TARGETS, ThreatHuntRun, ThreatHuntStatus
from secops_engine_sdk.engine.workflows.caller_identity import CallerIdentityWorkflow
from secops_engine_sdk.engine.workflows.threat_intel import ThreatIntelWorkflows

DEFAULT_ENVIRONMENT = "Default Environment"  # present on every tenant (system environment)
CASE_WAIT_S = 120
POLL_S = 10
MAX_DAYS = 30  # the SecOps UI: "30 days is the maximum time window for a hunt" (2027-01-02)
_OP_RE = re.compile(r"(?:^|/operations/)(th-(\d+))$")


def _rfc3339(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _epoch_ms(value: Any) -> Optional[datetime]:
    try:
        return datetime.fromtimestamp(int(value) / 1000, tz=timezone.utc)
    except (TypeError, ValueError):
        return None


def operation_id(operation: str) -> Tuple[str, Optional[str]]:
    """``(th-<n>, <n>)`` from an operation ID or resource name."""
    m = _OP_RE.search(str(operation).strip())
    if not m:
        raise ValueError(f"{operation!r} is not a threat hunt operation (expected th-<n> or .../operations/th-<n>).")
    return m.group(1), m.group(2)


class ThreatHuntWorkflow:
    def __init__(self, adapter: Any, ti: ThreatIntelWorkflows, caller: CallerIdentityWorkflow,
                 search_environments: Callable[..., Any], sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic):
        self.adapter = adapter
        self.ti = ti
        self.caller = caller
        self.search_environments = search_environments
        self.sleep = sleep
        self.clock = clock

    # -- run ---------------------------------------------------------------------

    def run(self, target_type: str, target: str, environment: str = DEFAULT_ENVIRONMENT,
            soar_user: Optional[str] = None, days: int = 7, start_time: Optional[datetime] = None,
            end_time: Optional[datetime] = None, confirm: bool = False,
            wait_for_case_s: int = CASE_WAIT_S) -> ThreatHuntRun:
        if not confirm:
            raise ValueError("Starting a threat hunt creates a SOAR case and runs for 1-2 hours; pass confirm=True.")
        ttype = str(target_type or "").strip().lower()
        if ttype not in THREAT_HUNT_TARGETS:
            raise ValueError(f"target_type must be one of {list(THREAT_HUNT_TARGETS)}.")
        value = str(target or "").strip()
        if not value:
            raise ValueError("target is required.")
        notes: List[str] = []
        if ttype == "campaign":
            value = self._campaign_alias(value, notes)
        start, end = self._interval(days, start_time, end_time)
        env_name, env_resource = self._environment(environment)
        user = self.caller.soar_user(soar_user)
        user_resource = f"{self.adapter._alpha_instance()}/legacySoarUsers/{user.soar_user_id}"
        body = {"interval": {"startTime": _rfc3339(start), "endTime": _rfc3339(end)}, ttype: value,
                "environment": env_resource, "legacySoarUser": user_resource}
        op = self.adapter.run_threat_hunt(body)
        name = str(op.get("name") or "")
        if not name:
            raise RuntimeError(f"runThreatHunt returned no operation: {op}")
        out = ThreatHuntRun(operation=name, state=str((op.get("metadata") or {}).get("state") or "RUNNING"),
                            target_type=ttype, target=value, environment=env_name, environment_resource=env_resource,
                            soar_user_id=user.soar_user_id, start_time=start, end_time=end, notes=notes)
        _, number = operation_id(name)
        deadline = self.clock() + max(0, int(wait_for_case_s))
        while True:
            title = self._case_title(number, ttype, value)
            if title:
                out.case_id, out.case_title = number, title
                break
            if self.clock() >= deadline:
                out.notes.append(f"Case {number} was not found within {wait_for_case_s}s; check it later with "
                                 "ti.threat_hunt.get.")
                break
            self.sleep(POLL_S)
        return out

    def _campaign_alias(self, ref: str, notes: List[str]) -> str:
        c = self.ti.get(ref)
        if c.collection_type.upper() != "CAMPAIGN":
            raise ValueError(f"{ref!r} is a {c.collection_type or 'collection'}; campaign hunts take a campaign.")
        if not c.aliases:
            raise ValueError(f"Campaign {c.gti_id} has no alias (hunts take the alias, for example CAMP.26.273).")
        if c.aliases[0] != ref:
            notes.append(f"{ref} resolved to campaign {c.aliases[0]}.")
        return c.aliases[0]

    @staticmethod
    def _interval(days: int, start: Optional[datetime], end: Optional[datetime]) -> Tuple[datetime, datetime]:
        if start or end:
            if not (start and end):
                raise ValueError("Pass both start_time and end_time, or neither.")
            if start.tzinfo is None or end.tzinfo is None:
                raise ValueError("start_time and end_time must be timezone-aware.")
            if start >= end:
                raise ValueError("start_time must be before end_time.")
            if end - start > timedelta(days=MAX_DAYS):
                raise ValueError(f"A hunt window is at most {MAX_DAYS} days; got {end - start}.")
            return start, end
        n = int(days)
        if not 1 <= n <= MAX_DAYS:
            raise ValueError(f"days must be between 1 and {MAX_DAYS}.")
        now = datetime.now(timezone.utc)
        return now - timedelta(days=n), now

    def _environment(self, ref: str) -> Tuple[str, str]:
        want = str(ref or "").strip()
        if not want:
            raise ValueError("environment is required (default: 'Default Environment').")
        batch = self.search_environments(query=want)
        items = list(getattr(batch, "items", None) or [])
        low = want.lower()
        hits = [e for e in items if low in (str(e.display_name).lower(), str(e.id).lower(),
                                           *(str(a).lower() for a in (e.aliases or [])))]
        if len(hits) != 1:
            known = ", ".join(sorted(str(e.display_name) for e in items)) or "none matched the search"
            raise ValueError(f"Environment {want!r} {'is ambiguous' if hits else 'not found'} ({known}).")
        env = hits[0]
        return str(env.display_name), f"{self.adapter._alpha_instance()}/environments/{env.id}"

    def _case_title(self, number: Optional[str], ttype: str, target: str) -> str:
        """The case title if case ``number`` is this hunt's case, else ``""``."""
        if not number:
            return ""
        try:
            case = self.adapter.get_case(number)
        except Exception:  # noqa: BLE001 - not there yet; the caller retries until the deadline
            return ""
        title = str(case.get("displayName") or "")
        ok = title.lower().startswith("threat hunt for") and target.lower() in title.lower()
        return title if ok else ""

    # -- get ---------------------------------------------------------------------

    def get(self, operation: str) -> ThreatHuntStatus:
        op_id, number = operation_id(operation)
        op = self.adapter.get_threat_hunt_operation(op_id)
        meta = op.get("metadata") or {}
        resp = op.get("response") or {}
        hunt_case = resp.get("threatHuntCase") or {}
        done = bool(op.get("done"))
        state = str(meta.get("state") or ("DONE" if done else "RUNNING"))
        err = op.get("error") or {}
        out = ThreatHuntStatus(
            operation=str(op.get("name") or op_id), state=state, done=done, findings="running",
            case_resource=str(hunt_case.get("name") or ""), case_environment=str(hunt_case.get("environment") or ""),
            case_status=str(hunt_case.get("status") or ""), case_create_time=_epoch_ms(hunt_case.get("createTime")),
            error=(str(err.get("message") or err) if err else None),
            raw={k: v for k, v in op.items() if k != "response"},
        )
        try:
            case = self.adapter.get_case(number) if number else {}
        except Exception as exc:  # noqa: BLE001 - recorded, never hidden
            case = {}
            out.notes.append(f"Case {number}: {type(exc).__name__}: {exc}")
        title = str(case.get("displayName") or "")
        if title.lower().startswith("threat hunt for"):
            out.case_id, out.case_title = number, title
            out.case_status = out.case_status or str(case.get("status") or "")
            out.case_environment = out.case_environment or str(case.get("environment") or "")
        elif case:
            out.notes.append(f"Case {number} is {title!r}, not a threat hunt case; the case ID is unknown.")
        if out.case_id:
            try:
                out.alert_count = len(self.adapter.list_case_alerts(out.case_id) or [])
            except Exception as exc:  # noqa: BLE001 - recorded, never hidden
                out.notes.append(f"Case alerts: {type(exc).__name__}: {exc}")
        if out.error or state in ("FAILED", "CANCELLED"):
            out.findings = "failed"
        elif done:
            if out.alert_count is None:
                out.findings = "completed; alert count unknown"
            else:
                out.findings = "no findings" if out.alert_count == 0 else f"{out.alert_count} alert(s)"
        return out
