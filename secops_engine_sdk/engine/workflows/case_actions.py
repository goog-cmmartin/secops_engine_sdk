from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

if TYPE_CHECKING:
    from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter

from secops_engine_sdk.engine.domain import (
    CaseAlertRecommendation,
    CaseAlertRecommendationJob,
    CaseAlertUpdateResult,
    CaseCommentRecord,
    CaseSummary,
    CaseUpdateResult,
)
from secops_engine_sdk.engine.parsing import parse_timestamp
from secops_engine_sdk.engine.workflows.case_closure import resolve_close_definition

# Case alert statuses are OPEN and CLOSE (verified live: "CLOSED" is rejected as an invalid value).
_ALERT_STATUS_ALIASES = {"CLOSED": "CLOSE", "CLOSE": "CLOSE", "OPENED": "OPEN", "OPEN": "OPEN"}


def _normalize_alert_status(status: str) -> str:
    value = status.strip().upper()
    return _ALERT_STATUS_ALIASES.get(value, value)


def _clean_id(raw_id: str) -> str:
    """Extracts the terminal identifier from a resource path."""
    return str(raw_id).strip().split("/")[-1]


def _normalize_case_priority(priority: str) -> str:
    """Normalizes priority string to API format (e.g., PRIORITY_CRITICAL or CRITICAL)."""
    p = priority.strip().upper()
    if p.startswith("PRIORITY_"):
        return p
    if p in ("LOW", "MEDIUM", "HIGH", "CRITICAL", "INFO", "UNKNOWN"):
        return f"PRIORITY_{p}"
    return p


def _normalize_alert_priority(priority: str) -> str:
    """Normalizes alert priority string (e.g., LOW, MEDIUM, HIGH, CRITICAL, INFO)."""
    p = priority.strip().upper()
    if p.startswith("PRIORITY_"):
        return p[len("PRIORITY_") :]
    return p


class UpdateCaseWorkflow:
    """Mutates one or more attributes of a Google SecOps case."""

    def __init__(self, adapter: Optional["GoogleSecOpsAdapter"] = None):
        if adapter is None:
            from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter

            adapter = GoogleSecOpsAdapter()
        self.adapter = adapter

    def execute(
        self,
        case_id: str,
        assignee: Optional[str] = None,
        stage: Optional[str] = None,
        incident: Optional[bool] = None,
        priority: Optional[str] = None,
        updates: Optional[Dict[str, Any]] = None,
        update_mask: Optional[str] = None,
    ) -> CaseUpdateResult:
        if not case_id or not str(case_id).strip():
            raise ValueError("case_id must be a non-empty string.")

        clean_case_id = _clean_id(case_id)
        payload: Dict[str, Any] = dict(updates or {})
        masks: List[str] = []

        if assignee is not None:
            payload["assignee"] = assignee.strip()
            masks.append("assignee")

        if stage is not None:
            payload["stage"] = stage.strip()
            masks.append("stage")

        if incident is not None:
            payload["incident"] = bool(incident)
            masks.append("incident")

        if priority is not None:
            payload["priority"] = _normalize_case_priority(priority)
            masks.append("priority")

        if not payload:
            raise ValueError("No update fields provided for case update.")

        effective_mask = update_mask or (",".join(masks) if masks else None)

        raw = self.adapter.update_case(
            case_id=clean_case_id,
            updates=payload,
            update_mask=effective_mask,
        )

        return CaseUpdateResult(
            case_id=clean_case_id,
            name=raw.get("name") or f"projects/{self.adapter.project_id}/locations/{self.adapter.location}/instances/{self.adapter.customer_id}/cases/{clean_case_id}",
            assignee=raw.get("assignee") or payload.get("assignee"),
            stage=raw.get("stage") or payload.get("stage"),
            incident=raw.get("incident") if "incident" in raw else payload.get("incident"),
            priority=raw.get("priority") or payload.get("priority"),
            status=raw.get("status"),
            display_name=raw.get("displayName"),
            raw=raw,
            updated_at=datetime.now(timezone.utc),
        )


class AssignCaseWorkflow:
    """Assigns a Google SecOps case to a SOC role (e.g. @Tier1) or user GUID."""

    def __init__(self, adapter: Optional["GoogleSecOpsAdapter"] = None):
        if adapter is None:
            from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter

            adapter = GoogleSecOpsAdapter()
        self.adapter = adapter
        self.update_workflow = UpdateCaseWorkflow(adapter=self.adapter)

    def execute(self, case_id: str, assignee: str) -> CaseUpdateResult:
        if not assignee or not assignee.strip():
            raise ValueError("assignee must be a non-empty string.")

        target = assignee.strip()
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in target):
            raise ValueError("assignee contains invalid control characters.")

        # If user passed an email address without a leading role '@', resolve the SOAR user GUID unambiguously.
        if not target.startswith("@") and "@" in target:
            esc_target = target.replace("\\", "\\\\").replace("'", "\\'")
            users_res = self.adapter.list_soar_users(
                filter=f"mail = '{esc_target}' or email = '{esc_target}' or displayName = '{esc_target}'",
                page_size=10,
            )
            users = users_res.get("legacySoarUsers", []) if isinstance(users_res, dict) else []
            q_lower = target.lower()
            exact_matches = [
                u for u in users
                if isinstance(u, dict)
                and q_lower in {
                    str(u.get("mail") or "").strip().lower(),
                    str(u.get("email") or "").strip().lower(),
                    str(u.get("displayName") or "").strip().lower(),
                    str(u.get("loginName") or "").strip().lower(),
                }
            ]
            if len(exact_matches) == 1:
                chosen = exact_matches[0]
            elif len(exact_matches) > 1:
                raise ValueError(
                    f"Ambiguous SOAR user match for '{target}': {len(exact_matches)} users matched."
                )
            elif len(users) == 1 and isinstance(users[0], dict):
                chosen = users[0]
            elif len(users) > 1:
                raise ValueError(
                    f"Ambiguous SOAR user match for '{target}': {len(users)} candidate users returned."
                )
            else:
                raise ValueError(f"No SOAR user found matching '{target}'.")

            guid = chosen.get("displayName") or chosen.get("id")
            if not guid:
                raise RuntimeError(f"Resolved SOAR user record for '{target}' has no displayName or id.")
            target = str(guid)

        return self.update_workflow.execute(
            case_id=case_id,
            assignee=target,
            update_mask="assignee",
        )


def tenant_stage_names(adapter: Any) -> List[str]:
    """Display names of the tenant's case stages, in pipeline order."""
    raw = adapter.list_case_stage_definitions(page_size=1000, order_by="order")
    items = raw.get("caseStageDefinitions", []) if isinstance(raw, dict) else []
    return [str(i.get("displayName")) for i in items if isinstance(i, dict) and i.get("displayName")]


def resolve_tenant_stage(adapter: Any, stage: str) -> Tuple[Optional[str], List[str]]:
    """(tenant spelling of ``stage`` or None, all tenant stage names); case-insensitive.

    Patching a stage the tenant doesn't define returns an opaque HTTP 500, so callers
    check first. Tenants can rename or replace the default SOAR stages.
    """
    names = tenant_stage_names(adapter)
    wanted = stage.strip().lower()
    return next((n for n in names if n.lower() == wanted), None), names


class SetCaseStageWorkflow:
    """Updates the lifecycle stage of a Google SecOps case."""

    def __init__(self, adapter: Optional["GoogleSecOpsAdapter"] = None):
        if adapter is None:
            from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter

            adapter = GoogleSecOpsAdapter()
        self.adapter = adapter
        self.update_workflow = UpdateCaseWorkflow(adapter=self.adapter)

    def _tenant_stage_names(self) -> list:
        return tenant_stage_names(self.adapter)

    def execute(self, case_id: str, stage: str) -> CaseUpdateResult:
        if not stage or not stage.strip():
            raise ValueError("stage must be a non-empty string.")
        requested = stage.strip()
        # An unknown stage makes the API return an opaque HTTP 500, so check it against the
        # tenant's configured stages first (case-insensitive) and use the canonical name.
        canonical, names = resolve_tenant_stage(self.adapter, requested)
        if canonical is None:
            raise ValueError(
                f"Unknown case stage '{requested}'. Stages configured on this tenant: {names or 'none'}."
            )

        return self.update_workflow.execute(
            case_id=case_id,
            stage=canonical,
            update_mask="stage",
        )


class SetCaseIncidentWorkflow:
    """Marks or unmarks a Google SecOps case as an Incident."""

    def __init__(self, adapter: Optional["GoogleSecOpsAdapter"] = None):
        if adapter is None:
            from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter

            adapter = GoogleSecOpsAdapter()
        self.adapter = adapter
        self.update_workflow = UpdateCaseWorkflow(adapter=self.adapter)

    def execute(self, case_id: str, incident: bool = True) -> CaseUpdateResult:
        return self.update_workflow.execute(
            case_id=case_id,
            incident=incident,
            update_mask="incident",
        )


class AddCaseCommentWorkflow:
    """Orchestrates posting comments to a SecOps case with strict error visibility."""

    def __init__(self, adapter: Optional["GoogleSecOpsAdapter"] = None):
        if adapter is None:
            from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter

            adapter = GoogleSecOpsAdapter()
        self.adapter = adapter

    def execute(self, case_id: str, comment: str) -> CaseCommentRecord:
        if not case_id or not str(case_id).strip():
            raise ValueError("case_id must be a non-empty string.")
        if not comment or not comment.strip():
            raise ValueError("comment cannot be empty or whitespace.")

        clean_case_id = _clean_id(case_id)
        raw_res = self.adapter.create_case_comment(case_id=clean_case_id, comment=comment.strip())
        from secops_engine_sdk.engine.workflows.case_wall import parse_case_comment_record

        return parse_case_comment_record(raw_res)


class UpdateCaseAlertWorkflow:
    """Mutates attributes (such as priority or status) of a specific case alert."""

    def __init__(self, adapter: Optional["GoogleSecOpsAdapter"] = None):
        if adapter is None:
            from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter

            adapter = GoogleSecOpsAdapter()
        self.adapter = adapter

    def execute(
        self,
        case_id: str,
        alert_id: str,
        priority: Optional[str] = None,
        status: Optional[str] = None,
        updates: Optional[Dict[str, Any]] = None,
        update_mask: Optional[str] = None,
        close_reason: Optional[str] = None,
        root_cause: Optional[str] = None,
        comment: Optional[str] = None,
    ) -> CaseAlertUpdateResult:
        if not case_id or not str(case_id).strip():
            raise ValueError("case_id must be a non-empty string.")
        if not alert_id or not str(alert_id).strip():
            raise ValueError("alert_id must be a non-empty string.")

        clean_case_id = _clean_id(case_id)
        clean_alert_id = _clean_id(alert_id)
        payload: Dict[str, Any] = dict(updates or {})
        masks: List[str] = []

        if priority is not None:
            payload["priority"] = _normalize_alert_priority(priority)
            masks.append("priority")

        closing = False
        if status is not None:
            payload["status"] = _normalize_alert_status(status)
            masks.append("status")
            closing = payload["status"] == "CLOSE"

        if closing:
            # Verified live 2026-12-31: CLOSE without closureDetails is rejected (400
            # "Closure details cannot be empty when closing alert").
            clean_reason, clean_root = resolve_close_definition(self.adapter, close_reason or "", root_cause or "")
            if comment is None or not str(comment).strip():
                raise ValueError("comment is required when closing an alert.")
            payload["closureDetails"] = {"reason": clean_reason, "rootCause": clean_root,
                                         "comment": str(comment).strip()}
            masks.append("closure_details")
        elif close_reason or root_cause or comment:
            raise ValueError("close_reason, root_cause and comment apply only when status is CLOSE.")

        if not payload:
            raise ValueError("No update fields provided for case alert update.")

        effective_mask = update_mask or (",".join(masks) if masks else None)

        try:
            raw = self.adapter.update_case_alert(
                case_id=clean_case_id,
                alert_id=clean_alert_id,
                updates=payload,
                update_mask=effective_mask,
            )
        except Exception as ex:
            if closing and "last alert" in str(ex).lower():
                raise ValueError(
                    f"Alert {clean_alert_id} is the last open alert in case {clean_case_id}; the platform "
                    f"does not close it on its own. Close the case instead: close_case({clean_case_id!r}, ...)."
                ) from ex
            raise

        return CaseAlertUpdateResult(
            alert_name=raw.get("name")
            or f"projects/{self.adapter.project_id}/locations/{self.adapter.location}/instances/{self.adapter.customer_id}/cases/{clean_case_id}/caseAlerts/{clean_alert_id}",
            case_id=clean_case_id,
            alert_id=clean_alert_id,
            priority=raw.get("priority") or payload.get("priority"),
            status=raw.get("status") or payload.get("status"),
            display_name=raw.get("displayName"),
            raw=raw,
            updated_at=datetime.now(timezone.utc),
        )


class SetCaseAlertPriorityWorkflow:
    """Updates the priority level of a specific case alert."""

    def __init__(self, adapter: Optional["GoogleSecOpsAdapter"] = None):
        if adapter is None:
            from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter

            adapter = GoogleSecOpsAdapter()
        self.adapter = adapter
        self.update_workflow = UpdateCaseAlertWorkflow(adapter=self.adapter)

    def execute(self, case_id: str, alert_id: str, priority: str) -> CaseAlertUpdateResult:
        if not priority or not priority.strip():
            raise ValueError("priority must be a non-empty string.")

        return self.update_workflow.execute(
            case_id=case_id,
            alert_id=alert_id,
            priority=priority.strip(),
            update_mask="priority",
        )


class CreateCaseAlertRecommendationWorkflow:
    """Initiates an asynchronous request to generate a Gemini AI recommendation for an alert."""

    def __init__(self, adapter: Optional["GoogleSecOpsAdapter"] = None):
        if adapter is None:
            from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter

            adapter = GoogleSecOpsAdapter()
        self.adapter = adapter

    def execute(self, case_id: str, alert_id: str) -> CaseAlertRecommendationJob:
        if not case_id or not str(case_id).strip():
            raise ValueError("case_id must be a non-empty string.")
        if not alert_id or not str(alert_id).strip():
            raise ValueError("alert_id must be a non-empty string.")

        clean_case_id = _clean_id(case_id)
        clean_alert_id = _clean_id(alert_id)

        raw = self.adapter.create_case_alert_recommendation(
            case_id=clean_case_id,
            alert_id=clean_alert_id,
        )
        rec_id = raw.get("recommendationId")
        if not rec_id:
            raise RuntimeError(
                f"Failed to initiate recommendation for alert {clean_alert_id} in case {clean_case_id}: missing recommendationId in response."
            )

        return CaseAlertRecommendationJob(
            case_id=clean_case_id,
            alert_id=clean_alert_id,
            recommendation_id=rec_id,
            created_at=datetime.now(timezone.utc),
            raw=raw,
        )


class FetchCaseAlertRecommendationWorkflow:
    """Fetches a previously generated Gemini AI recommendation for a case alert."""

    def __init__(self, adapter: Optional["GoogleSecOpsAdapter"] = None):
        if adapter is None:
            from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter

            adapter = GoogleSecOpsAdapter()
        self.adapter = adapter

    def execute(self, case_id: str, recommendation_id: str) -> CaseAlertRecommendation:
        if not case_id or not str(case_id).strip():
            raise ValueError("case_id must be a non-empty string.")
        if not recommendation_id or not str(recommendation_id).strip():
            raise ValueError("recommendation_id must be a non-empty string.")

        clean_case_id = _clean_id(case_id)
        clean_rec_id = str(recommendation_id).strip()

        try:
            raw = self.adapter.fetch_case_alert_recommendation(
                case_id=clean_case_id,
                recommendation_id=clean_rec_id,
            )
            state = raw.get("state", "UNSPECIFIED")
            return CaseAlertRecommendation(
                case_id=clean_case_id,
                recommendation_id=clean_rec_id,
                state=state,
                recommendation=raw.get("recommendation"),
                alert_identifier_to_case_id=raw.get("alertIdentifierToCaseId", {}),
                marketplace_actions_triggered_manually=raw.get("marketplaceActionsTriggeredManually", []),
                status_message=None,
                raw=raw,
                fetched_at=datetime.now(timezone.utc),
            )
        except RuntimeError as e:
            err_msg = str(e)
            if "insufficient historical data" in err_msg.lower() or "[409]" in err_msg:
                return CaseAlertRecommendation(
                    case_id=clean_case_id,
                    recommendation_id=clean_rec_id,
                    state="FAILED",
                    recommendation=None,
                    status_message=err_msg,
                    raw={"error": err_msg},
                    fetched_at=datetime.now(timezone.utc),
                )
            if "rst_stream" in err_msg.lower() or "[500]" in err_msg:
                return CaseAlertRecommendation(
                    case_id=clean_case_id,
                    recommendation_id=clean_rec_id,
                    state="RUNNING",
                    recommendation=None,
                    status_message=f"Recommendation is computing on Google SecOps backend ({err_msg}).",
                    raw={"status": "computing", "error": err_msg},
                    fetched_at=datetime.now(timezone.utc),
                )
            raise


class GetCaseAlertRecommendationWorkflow:
    """End-to-end workflow: creates a Gemini recommendation for an alert and polls until completion."""

    def __init__(self, adapter: Optional["GoogleSecOpsAdapter"] = None):
        if adapter is None:
            from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter

            adapter = GoogleSecOpsAdapter()
        self.adapter = adapter
        self.create_workflow = CreateCaseAlertRecommendationWorkflow(adapter=self.adapter)
        self.fetch_workflow = FetchCaseAlertRecommendationWorkflow(adapter=self.adapter)

    def execute(
        self,
        case_id: str,
        alert_id: str,
        timeout_sec: float = 30.0,
        poll_interval_sec: float = 2.0,
    ) -> CaseAlertRecommendation:
        import time

        job = self.create_workflow.execute(case_id=case_id, alert_id=alert_id)
        start_time = time.time()

        while True:
            rec = self.fetch_workflow.execute(
                case_id=job.case_id,
                recommendation_id=job.recommendation_id,
            )
            if rec.state in ("SUCCEEDED", "FAILED"):
                return rec

            elapsed = time.time() - start_time
            if elapsed >= timeout_sec:
                return CaseAlertRecommendation(
                    case_id=job.case_id,
                    recommendation_id=job.recommendation_id,
                    state="RUNNING",
                    recommendation=rec.recommendation,
                    status_message=f"Polling timed out after {timeout_sec:.1f}s while state was {rec.state}.",
                    raw=rec.raw,
                    fetched_at=datetime.now(timezone.utc),
                )

            time.sleep(poll_interval_sec)


class GetOrCreateCaseSummaryWorkflow:
    """Gets or initiates creation of an AI-driven summary for a SOAR case."""

    def __init__(self, adapter: Optional["GoogleSecOpsAdapter"] = None):
        if adapter is None:
            from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter

            adapter = GoogleSecOpsAdapter()
        self.adapter = adapter

    def execute(self, case_id: str) -> CaseSummary:
        clean_case_id = _clean_id(case_id)
        try:
            raw = self.adapter.get_or_create_case_summary(case_id=clean_case_id)
            state = raw.get("state", "SUMMARY_STATE_UNSPECIFIED")
            markdown_results = raw.get("markdownResults") or {}
            if isinstance(markdown_results, dict):
                summary = raw.get("summary") or markdown_results.get("summary")
                reasons = raw.get("reasons") or markdown_results.get("reasons") or []
                next_steps = raw.get("nextSteps") or markdown_results.get("nextSteps") or []
            else:
                summary = raw.get("summary")
                reasons = raw.get("reasons", [])
                next_steps = raw.get("nextSteps", [])

            update_time = None
            raw_update_time = raw.get("updateTime")
            if raw_update_time:
                try:
                    if str(raw_update_time).isdigit():
                        update_time = datetime.fromtimestamp(int(raw_update_time) / 1000.0, tz=timezone.utc)
                    else:
                        update_time = datetime.fromisoformat(str(raw_update_time).replace("Z", "+00:00"))
                except Exception:
                    update_time = None

            return CaseSummary(
                case_id=clean_case_id,
                state=state,
                summary=summary,
                reasons=reasons,
                next_steps=next_steps,
                markdown_results=markdown_results if isinstance(markdown_results, dict) else None,
                update_time=update_time,
                raw=raw,
                fetched_at=datetime.now(timezone.utc),
            )
        except RuntimeError as e:
            err_msg = str(e)
            if "rst_stream" in err_msg.lower() or "[500]" in err_msg:
                return CaseSummary(
                    case_id=clean_case_id,
                    state="IN_PROGRESS",
                    summary=None,
                    reasons=[],
                    next_steps=[],
                    markdown_results=None,
                    update_time=None,
                    raw={"status": "computing", "error": err_msg},
                    fetched_at=datetime.now(timezone.utc),
                )
            raise


class GetCaseSummaryWorkflow:
    """End-to-end workflow: requests Gemini AI case summary and polls until complete."""

    def __init__(self, adapter: Optional["GoogleSecOpsAdapter"] = None):
        if adapter is None:
            from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter

            adapter = GoogleSecOpsAdapter()
        self.adapter = adapter
        self.summary_workflow = GetOrCreateCaseSummaryWorkflow(adapter=self.adapter)

    def execute(
        self,
        case_id: str,
        timeout_sec: float = 90.0,
        poll_interval_sec: float = 3.0,
    ) -> CaseSummary:
        import time

        start_time = time.time()
        while True:
            summary = self.summary_workflow.execute(case_id=case_id)
            if summary.state in ("SUCCESSFUL", "ERROR"):
                return summary

            elapsed = time.time() - start_time
            if elapsed >= timeout_sec:
                return summary

            time.sleep(poll_interval_sec)
