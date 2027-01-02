"""Manual SOAR case creation (``case.create_manual``).

Verified on gus-sdl (2027-01-02):
- ``POST v1alpha/.../legacyCases:createManualCase`` (v1 and v1beta: 404). ``title`` and
  ``assignedUser`` are required (400 otherwise). ``assignedUser`` accepts the SOAR user GUID,
  ``environment`` the environment name, ``priority`` the bare enum (``MEDIUM``; the
  ``PRIORITY_MEDIUM`` form used elsewhere is rejected). The response is ``{"payload": "<case id>"}``.
- The case opened in the Triage stage with one alert named ``alertName``; detections attached
  afterwards with ``case.evidence.attach`` (100 retrohunt detections attached to case 28943).
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from secops_engine_sdk.engine.domain.manual_case import ManualCaseResult

MANUAL_CASE_PRIORITIES = ("INFORMATIVE", "LOW", "MEDIUM", "HIGH", "CRITICAL")
MAX_EVIDENCE = 100


def normalize_priority(priority: str) -> str:
    p = str(priority or "").strip().upper()
    p = p[len("PRIORITY_"):] if p.startswith("PRIORITY_") else p
    if p not in MANUAL_CASE_PRIORITIES:
        raise ValueError(f"priority must be one of {list(MANUAL_CASE_PRIORITIES)}, got {priority!r}.")
    return p


class CreateManualCaseWorkflow:
    def __init__(self, adapter: Any, caller_soar_user: Callable[[], str],
                 attach: Optional[Callable[[str, List[str]], Any]] = None):
        self.adapter = adapter
        self.caller_soar_user = caller_soar_user
        self.attach = attach

    def execute(self, title: str, reason: str = "", assigned_user: Optional[str] = None,
                environment: str = "Default Environment", priority: str = "MEDIUM",
                tags: Optional[List[str]] = None, alert_name: Optional[str] = None,
                evidence_ids: Optional[List[str]] = None, confirm: bool = False) -> ManualCaseResult:
        if not confirm:
            raise ValueError("Creating a SOAR case writes to the tenant; pass confirm=True.")
        if not str(title or "").strip():
            raise ValueError("title is required.")
        user = str(assigned_user or "").strip() or self.caller_soar_user()
        prio = normalize_priority(priority)
        body: Dict[str, Any] = {"title": title.strip(), "assignedUser": user, "environment": environment,
                                "priority": prio}
        if reason:
            body["reason"] = reason
        if tags:
            body["tags"] = list(tags)
        if alert_name:
            body["alertName"] = alert_name
        raw = self.adapter.create_manual_case(body)
        case_id = str(raw.get("payload") or "").strip()
        if not case_id:
            raise RuntimeError(f"createManualCase returned no case ID: {raw}")
        out = ManualCaseResult(case_id=case_id, title=body["title"], assigned_user=user, environment=environment,
                               priority=prio, raw=raw)
        ids = [str(i) for i in (evidence_ids or []) if str(i).strip()]
        if ids:
            if self.attach is None:
                raise RuntimeError("No evidence attach function configured.")
            if len(ids) > MAX_EVIDENCE:
                out.notes.append(f"Attached the first {MAX_EVIDENCE} of {len(ids)} evidence items.")
                ids = ids[:MAX_EVIDENCE]
            self.attach(case_id, ids)
            out.attached = len(ids)
        return out
