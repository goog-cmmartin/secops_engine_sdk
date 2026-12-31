"""Closing and reopening SOAR cases (``cases:executeBulkClose`` / ``cases:executeBulkReopen``).

Behaviour verified live 2026-12-31 on a demo tenant:
- Closing sets the case to CLOSED and closes its open alerts (alert status ``CLOSE``). It
  also reassigns the case to the calling user and terminates its playbook workflow
  (``workflowStatus`` TERMINATED).
- Reopening sets the case back to OPENED and its alerts to OPEN, but keeps the new
  assignee; the playbook workflow does not resume where it was.
- Both calls return an empty body and take effect immediately.
- Close reasons and root causes are configured as pairs (``caseCloseDefinitions``).
"""

from typing import Any, Dict, Iterable, List, Optional, Tuple

from secops_engine_sdk.engine.domain import CaseClosureResult, CaseStatusSnapshot

CLOSE_REASONS = ("MALICIOUS", "NOT_MALICIOUS", "MAINTENANCE", "INCONCLUSIVE", "UNKNOWN")
CONFIRM_THRESHOLD = 10


def normalize_case_ids(case_ids: Any) -> List[str]:
    """Returns de-duplicated numeric case IDs (order kept); accepts one ID or an iterable."""
    items: Iterable[Any] = [case_ids] if isinstance(case_ids, (str, int)) else (case_ids or [])
    out: List[str] = []
    for raw in items:
        text = str(raw).strip().split("/")[-1]
        if not text.isdigit():
            raise ValueError(f"Case IDs must be numeric, got {raw!r}.")
        if text not in out:
            out.append(text)
    if not out:
        raise ValueError("At least one case ID is required.")
    return out


def _require_text(value: Optional[str], name: str) -> str:
    if value is None or not str(value).strip():
        raise ValueError(f"{name} is required.")
    return str(value).strip()


def resolve_close_definition(adapter: Any, reason: str, root_cause: str) -> Tuple[str, str]:
    """Checks ``(reason, root_cause)`` against the tenant's case close definitions.

    Matching is case-insensitive; returns the canonical reason and root cause text.
    Raises ``ValueError`` listing the valid root causes for the reason when there is no match.
    """
    clean_reason = _require_text(reason, "reason").upper()
    if clean_reason not in CLOSE_REASONS:
        raise ValueError(f"reason must be one of {', '.join(CLOSE_REASONS)}; got {reason!r}.")
    wanted = _require_text(root_cause, "root_cause")
    definitions: List[Dict[str, Any]] = []
    token: Optional[str] = None
    while True:
        page = adapter.list_case_close_definitions(page_size=1000, page_token=token)
        definitions.extend(page.get("caseCloseDefinitions") or [])
        token = page.get("nextPageToken")
        if not token:
            break
    valid = [d.get("rootCause", "") for d in definitions if (d.get("closeReason") or "").upper() == clean_reason]
    for candidate in valid:
        if candidate.strip().lower() == wanted.lower():
            return clean_reason, candidate
    options = ", ".join(repr(v) for v in valid) or "none configured"
    raise ValueError(f"Root cause {wanted!r} is not configured for reason {clean_reason}. Valid root causes: {options}.")


class CaseClosureWorkflow:
    """Closes or reopens cases, skipping cases already in the target state."""

    def __init__(self, adapter: Any):
        self.adapter = adapter

    def _snapshot(self, case_id: str) -> CaseStatusSnapshot:
        case = self.adapter.get_case(case_id)
        alerts = self.adapter.list_case_alerts(case_id)
        alerts = alerts if isinstance(alerts, list) else (alerts or {}).get("caseAlerts", [])
        counts: Dict[str, int] = {}
        for a in alerts:
            status = a.get("status") or "UNKNOWN"
            counts[status] = counts.get(status, 0) + 1
        return CaseStatusSnapshot(case_id=case_id, status=case.get("status"), stage=case.get("stage"),
                                  assignee=case.get("assignee"), workflow_status=case.get("workflowStatus"),
                                  alert_status_counts=counts)

    def _check_count(self, ids: List[str], confirm: bool, verb: str) -> None:
        if len(ids) > CONFIRM_THRESHOLD and not confirm:
            raise ValueError(f"Refusing to {verb} {len(ids)} cases without confirm=True "
                             f"(more than {CONFIRM_THRESHOLD}).")

    def _finish(self, result: CaseClosureResult, before: Dict[str, CaseStatusSnapshot], target: str) -> CaseClosureResult:
        for cid in result.requested_case_ids:
            after = self._snapshot(cid)
            result.cases.append(after)
            if cid in result.changed_case_ids:
                if after.status != target:
                    result.warnings.append(f"Case {cid} reads back as {after.status}, expected {target}.")
                if after.assignee != before[cid].assignee:
                    result.warnings.append(f"Case {cid} assignee changed from {before[cid].assignee} to "
                                           f"{after.assignee} (the platform assigns the case to the caller).")
        return result

    def close(self, case_ids: Any, reason: str, root_cause: str, comment: str,
              confirm: bool = False) -> CaseClosureResult:
        ids = normalize_case_ids(case_ids)
        clean_comment = _require_text(comment, "comment")
        clean_reason, clean_root = resolve_close_definition(self.adapter, reason, root_cause)
        self._check_count(ids, confirm, "close")
        before = {cid: self._snapshot(cid) for cid in ids}
        result = CaseClosureResult(action="close", requested_case_ids=ids, close_reason=clean_reason,
                                   root_cause=clean_root, comment=clean_comment)
        for cid in ids:
            if before[cid].status == "CLOSED":
                result.skipped[cid] = "already CLOSED"
            else:
                result.changed_case_ids.append(cid)
        if result.changed_case_ids:
            self.adapter.bulk_close_cases([int(c) for c in result.changed_case_ids], clean_reason,
                                          clean_root, clean_comment)
        return self._finish(result, before, "CLOSED")

    def reopen(self, case_ids: Any, comment: str, confirm: bool = False) -> CaseClosureResult:
        ids = normalize_case_ids(case_ids)
        clean_comment = _require_text(comment, "comment")
        self._check_count(ids, confirm, "reopen")
        before = {cid: self._snapshot(cid) for cid in ids}
        result = CaseClosureResult(action="reopen", requested_case_ids=ids, comment=clean_comment)
        for cid in ids:
            if before[cid].status != "CLOSED":
                result.skipped[cid] = f"not CLOSED ({before[cid].status})"
            else:
                result.changed_case_ids.append(cid)
        if result.changed_case_ids:
            self.adapter.bulk_reopen_cases([int(c) for c in result.changed_case_ids], clean_comment)
        return self._finish(result, before, "OPENED")
