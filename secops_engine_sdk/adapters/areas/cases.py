"""Google SecOps adapter: Cases, alerts, comments, wall, evidence, remediation plans, investigations."""

import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Union


from secops_engine_sdk.adapters._transport import (
    AdapterTransport,
)


class CasesApi(AdapterTransport):
    """Cases, alerts, comments, wall, evidence, remediation plans, investigations."""

    def get_case(self, case_id: str) -> Dict[str, Any]:
        """Fetches raw case metadata by case ID."""
        case_id_clean = self._encode_segment(case_id, "case_id")
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/cases/{case_id_clean}"
        res = self._request("GET", path)
        if not isinstance(res, dict) or "name" not in res:
            raise RuntimeError(f"Case '{case_id}' not found or invalid response from SecOps.")
        return res

    def update_case(
        self,
        case_id: str,
        updates: Dict[str, Any],
        update_mask: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Updates case metadata and returns the confirmed case record."""
        raw_id = case_id.split("/")[-1]
        case_id_clean = urllib.parse.quote(raw_id, safe="")
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/cases/{case_id_clean}"
        params: Dict[str, Any] = {}
        if update_mask:
            params["updateMask"] = update_mask
        body = dict(updates)
        if "name" not in body:
            body["name"] = f"projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/cases/{raw_id}"
        res = self._request("PATCH", path, body=body, params=params if params else None)
        if not isinstance(res, dict):
            raise RuntimeError(f"Failed to update case {case_id}: invalid provider response.")
        return res

    def bulk_close_cases(
        self,
        case_ids: List[int],
        close_reason: str,
        root_cause: Optional[str] = None,
        close_comment: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Closes cases (``cases:executeBulkClose``); also closes their open alerts."""
        body: Dict[str, Any] = {"casesIds": [int(c) for c in case_ids], "closeReason": close_reason}
        if root_cause:
            body["rootCause"] = root_cause
        if close_comment:
            body["closeComment"] = close_comment
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/cases:executeBulkClose"
        res = self._request("POST", path, body=body)
        return res if isinstance(res, dict) else {}

    def bulk_reopen_cases(self, case_ids: List[int], reopen_comment: str) -> Dict[str, Any]:
        """Reopens closed cases (``cases:executeBulkReopen``)."""
        body = {"casesIds": [int(c) for c in case_ids], "reopenComment": reopen_comment}
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/cases:executeBulkReopen"
        res = self._request("POST", path, body=body)
        return res if isinstance(res, dict) else {}

    def list_case_alerts(
        self,
        case_id: str,
        expand: Optional[str] = None,
        filter: Optional[str] = None,
        page_size: Optional[int] = None,
        page_token: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Lists all alerts associated with a specific case (auto-paginated)."""
        case_id_clean = urllib.parse.quote(case_id.split("/")[-1], safe="")
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/cases/{case_id_clean}/caseAlerts"
        params: Dict[str, Any] = {}
        if expand:
            params["expand"] = expand
        if filter:
            params["filter"] = filter
        if page_size:
            params["pageSize"] = page_size
        return self._paginate_list_field(
            path, "caseAlerts", "list_case_alerts", params=params, page_token=page_token
        )

    def list_cases(
        self,
        filter: str = "",
        page_size: int = 1000,
        page_token: Optional[str] = None,
        order_by: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists cases from the native ``cases`` collection (one page).

        ``GET /v1alpha/projects/{project}/locations/{loc}/instances/{customer}/cases``.
        Returns the raw response dict: ``cases`` (list), ``nextPageToken`` and
        ``totalSize``. The server rejects ``pageSize`` > 1000 with HTTP 400 and
        defaults to 50 when it is omitted. ``filter`` uses quoted string literals
        (``status="OPENED" AND environment="Demoverse"``); invalid filters raise
        :class:`SecOpsApiError`. See
        ``discovery/observations/04_case_list_native_collection.md``.
        """
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/cases"
        params: Dict[str, Any] = {}
        if page_size:
            params["pageSize"] = int(page_size)
        if filter:
            params["filter"] = filter
        if page_token:
            params["pageToken"] = page_token
        if order_by:
            params["orderBy"] = order_by
        # The endpoint intermittently answers valid requests with HTTP 500
        # "Internal error encountered" (~3 in 110 live calls; each identical
        # request succeeded on retry). _request retries 500 for idempotent GETs
        # with backoff and records each retry, so no extra loop is needed here.
        res = self._request("GET", path, params=params if params else None)
        if not isinstance(res, dict):
            raise RuntimeError("Failed to list cases: invalid provider response (expected JSON object).")
        return res

    def get_case_alert(self, alert_name: str) -> Dict[str, Any]:
        """Fetches specific alert details by resource name."""
        clean_name = self._resolve_instance_resource(
            alert_name, "cases", allow_nested_collections=("caseAlerts",)
        )
        path = f"/v1alpha/{clean_name}"
        res = self._request("GET", path)
        if not isinstance(res, dict) or "name" not in res:
            raise RuntimeError(f"Case Alert '{alert_name}' not found.")
        return res

    def update_case_alert(
        self,
        case_id: str,
        alert_id: str,
        updates: Dict[str, Any],
        update_mask: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Updates case alert details (e.g. priority, status) and returns the confirmed record."""
        raw_case_id = case_id.split("/")[-1]
        raw_alert_id = alert_id.split("/")[-1]
        case_id_clean = urllib.parse.quote(raw_case_id, safe="")
        alert_id_clean = urllib.parse.quote(raw_alert_id, safe="")
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/cases/{case_id_clean}/caseAlerts/{alert_id_clean}"
        params: Dict[str, Any] = {}
        if update_mask:
            params["updateMask"] = update_mask
        body = dict(updates)
        if "name" not in body:
            body["name"] = f"projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/cases/{raw_case_id}/caseAlerts/{raw_alert_id}"
        res = self._request("PATCH", path, body=body, params=params if params else None)
        if not isinstance(res, dict):
            raise RuntimeError(f"Failed to update alert {alert_id} for case {case_id}: invalid provider response.")
        return res

    def create_case_alert_recommendation(
        self,
        case_id: str,
        alert_id: str,
    ) -> Dict[str, Any]:
        """Initiates an asynchronous request to generate a Gemini AI recommendation for a case alert."""
        raw_case_id = case_id.split("/")[-1]
        raw_alert_id = alert_id.split("/")[-1]
        case_id_clean = urllib.parse.quote(raw_case_id, safe="")
        alert_id_clean = urllib.parse.quote(raw_alert_id, safe="")
        path = f"/v1/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/cases/{case_id_clean}/caseAlerts/{alert_id_clean}:createRecommendationLongRunning"
        res = self._request("POST", path, body={})
        if not isinstance(res, dict):
            raise RuntimeError(f"Failed to create recommendation for alert {alert_id} in case {case_id}: invalid response.")
        return res

    def fetch_case_alert_recommendation(
        self,
        case_id: str,
        recommendation_id: str,
    ) -> Dict[str, Any]:
        """Fetches a previously generated AI recommendation for a case alert using its recommendationId."""
        raw_case_id = case_id.split("/")[-1]
        case_id_clean = urllib.parse.quote(raw_case_id, safe="")
        path = f"/v1/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/cases/{case_id_clean}/caseAlerts:fetchRecommendation"
        params = {"recommendationId": recommendation_id}
        res = self._request("GET", path, params=params)
        if not isinstance(res, dict):
            raise RuntimeError(f"Failed to fetch recommendation {recommendation_id} for case {case_id}: invalid response.")
        return res

    def get_or_create_case_summary(self, case_id: str) -> Dict[str, Any]:
        """Gets or initiates creation of an AI-driven summary for a SOAR case using v1alpha endpoint."""
        raw_case_id = case_id.split("/")[-1]
        case_id_clean = urllib.parse.quote(raw_case_id, safe="")
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/cases/{case_id_clean}:getOrCreateCaseSummary"
        res = self._request("POST", path, body={})
        if not isinstance(res, dict):
            raise RuntimeError(f"Failed to get/create summary for case {case_id}: invalid response.")
        return res

    def create_manual_case(self, body: Dict[str, Any]) -> Dict[str, Any]:
        """Creates a SOAR case by hand (``legacyCases:createManualCase``, v1alpha only).

        Verified on gus-sdl (2027-01-02): v1 and v1beta return 404; v1alpha with an empty
        body returns 400 "'Title' must not be empty., 'Assigned User' must not be empty.".
        """
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/legacyCases:createManualCase"
        res = self._request("POST", path, body=body)
        return res if isinstance(res, dict) else {}

    def batch_attach_case_evidence(
        self,
        case_id: Union[str, int],
        evidence_requests: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Batch attaches evidence items (e.g. EVIDENCE_TYPE_DETECTION, EVIDENCE_TYPE_EVENT) to a case.

        Args:
            case_id: The ID or resource name of the case.
            evidence_requests: List of evidence items or requests. Each item should have 'evidenceId'
                and 'evidenceType', e.g.
                {'evidenceId': '...', 'evidenceType': 'EVIDENCE_TYPE_DETECTION'}
                or wrapped as {'attachCaseEvidenceRequest': {'evidenceId': ..., 'evidenceType': ...}}.

        Returns:
            Dict containing 'caseEvidences' list.
        """
        raw_case_id = str(case_id).split("/")[-1]
        case_id_clean = urllib.parse.quote(raw_case_id, safe="")
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/cases/{case_id_clean}:batchAttachEvidence"

        formatted_requests = []
        for req in evidence_requests:
            if "attachCaseEvidenceRequest" in req:
                formatted_requests.append(req)
            elif "evidenceId" in req and "evidenceType" in req:
                formatted_requests.append({
                    "attachCaseEvidenceRequest": {
                        "evidenceId": req["evidenceId"],
                        "evidenceType": req["evidenceType"],
                    }
                })
            else:
                formatted_requests.append(req)

        body = {"requests": formatted_requests}
        res = self._request("POST", path, body=body)
        if not isinstance(res, dict):
            raise RuntimeError(f"Failed to attach evidence to case {case_id}: invalid provider response.")
        return res

    def batch_detach_case_evidence(
        self,
        case_id: Union[str, int],
        evidence_requests: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Batch detaches evidence items from a case.

        Args:
            case_id: The ID or resource name of the case.
            evidence_requests: List of items. Each item must have 'evidenceId' and 'evidenceType',
                e.g. {'evidenceId': '...', 'evidenceType': 'EVIDENCE_TYPE_DETECTION'}.

        Returns:
            Dict response (empty on success).
        """
        raw_case_id = str(case_id).split("/")[-1]
        case_id_clean = urllib.parse.quote(raw_case_id, safe="")
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/cases/{case_id_clean}:batchDetachEvidence"

        formatted_requests = []
        for req in evidence_requests:
            if "evidenceId" in req and "evidenceType" in req:
                formatted_requests.append({
                    "evidenceId": req["evidenceId"],
                    "evidenceType": req["evidenceType"],
                })
            else:
                formatted_requests.append(req)

        body = {"requests": formatted_requests}
        res = self._request("POST", path, body=body)
        if not isinstance(res, dict):
            raise RuntimeError(f"Failed to detach evidence from case {case_id}: invalid provider response.")
        return res

    def list_remediation_plans(
        self,
        case_id: Optional[Union[str, int]] = None,
        filter: Optional[str] = None,
        page_size: Optional[int] = None,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists AI-generated agentic response / remediation plans for cases or alerts.

        Args:
            case_id: Optional case ID or case resource name to filter by.
            filter: Optional Chronicle filter expression (e.g. 'caseId = 108188').
            page_size: Optional max number of results per page.
            page_token: Optional pagination page token.

        Returns:
            Dict containing 'remediationPlans' list and 'totalSize'.
        """
        proj = self.project_number or self.project_id
        path = f"/v1alpha/projects/{proj}/locations/{self.location}/instances/{self.customer_id}/remediationPlans"
        params: Dict[str, Any] = {}
        if filter:
            params["filter"] = filter
        elif case_id is not None:
            raw_case_id = self._validate_segment(case_id, "case_id")
            if not re.fullmatch(r"[A-Za-z0-9_-]+", raw_case_id):
                raise ValueError(f"Invalid case_id for filter: {case_id!r}")
            params["filter"] = f"caseId = {raw_case_id}"
        if page_size is not None:
            params["pageSize"] = int(page_size)
        if page_token is not None:
            params["pageToken"] = str(page_token)
        res = self._request("GET", path, params=params)
        if not isinstance(res, dict):
            raise RuntimeError(f"Failed to list remediation plans: invalid response {type(res)}.")
        return res

    def get_remediation_plan(self, plan_id: str) -> Dict[str, Any]:
        """Fetches a specific AI-generated agentic response / remediation plan.

        Args:
            plan_id: The remediation plan ID (e.g. '45') or full resource path.

        Returns:
            Dict containing the remediation plan details and embedded actions.
        """
        raw_plan_id = str(plan_id).split("/")[-1]
        plan_id_clean = urllib.parse.quote(raw_plan_id, safe="")
        proj = self.project_number or self.project_id
        path = f"/v1alpha/projects/{proj}/locations/{self.location}/instances/{self.customer_id}/remediationPlans/{plan_id_clean}"
        res = self._request("GET", path)
        if not isinstance(res, dict):
            raise RuntimeError(f"Failed to get remediation plan {plan_id}: invalid response {type(res)}.")
        return res

    def list_remediation_actions(
        self,
        plan_id: str,
        page_size: Optional[int] = None,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists actions belonging to an AI-generated remediation plan.

        Args:
            plan_id: The remediation plan ID or resource path.
            page_size: Optional pagination page size.
            page_token: Optional pagination token.

        Returns:
            Dict containing 'remediationActions' list and 'totalSize'.
        """
        raw_plan_id = str(plan_id).split("/")[-1]
        plan_id_clean = urllib.parse.quote(raw_plan_id, safe="")
        proj = self.project_number or self.project_id
        path = f"/v1alpha/projects/{proj}/locations/{self.location}/instances/{self.customer_id}/remediationPlans/{plan_id_clean}/remediationActions"
        params: Dict[str, Any] = {}
        if page_size is not None:
            params["pageSize"] = int(page_size)
        if page_token is not None:
            params["pageToken"] = str(page_token)
        res = self._request("GET", path, params=params)
        if not isinstance(res, dict):
            raise RuntimeError(f"Failed to list remediation actions for plan {plan_id}: invalid response {type(res)}.")
        return res

    def generate_remediation_plan(self, siem_alert_id: str) -> Dict[str, Any]:
        """Asks the Remediation Agent for a plan (``remediationPlans:generate``).

        Verified live 2026-12-31: returns the alert's existing active plan unchanged, or a
        new plan in REMEDIATION_PLAN_STATE_INITIALIZED (trigger MANUAL) that REMa fills in
        the background (about 5 minutes to SUGGESTED). Nothing is executed.
        """
        clean = self._validate_segment(siem_alert_id, "siem_alert_id")
        proj = self.project_number or self.project_id
        path = f"/v1alpha/projects/{proj}/locations/{self.location}/instances/{self.customer_id}/remediationPlans:generate"
        return self._expect_dict(self._request("POST", path, body={"siemAlertId": clean}), "generate_remediation_plan")

    def execute_remediation_plan(self, plan_id: str, actions: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Runs remediation actions of a plan (``remediationPlans/{id}:execute``).

        ``actions`` are RemediationAction objects. One with a ``name`` runs that plan
        action; one without a ``name`` is added to the plan as an analyst action and run.
        Verified live 2026-12-31: the body is ``{"actions": [{"action": {...}}]}``, and a
        request without ``actions`` runs EVERY action in the plan, so an empty list is
        refused here.
        """
        if not actions:
            raise ValueError("execute_remediation_plan needs at least one action; without one the platform "
                             "runs every action in the plan.")
        pid = self._validate_segment(plan_id, "plan_id")
        proj = self.project_number or self.project_id
        path = f"/v1alpha/projects/{proj}/locations/{self.location}/instances/{self.customer_id}/remediationPlans/{pid}:execute"
        body = {"actions": [{"action": dict(a)} for a in actions]}
        return self._expect_dict(self._request("POST", path, body=body), "execute_remediation_plan")

    def list_remediation_action_executions(
        self,
        plan_id: str,
        action_id: Optional[str] = None,
        include_all_executions: bool = False,
        page_size: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Execution records of a plan's actions (``.../remediationActionExecutions``); ``-`` means every action."""
        pid = self._validate_segment(plan_id, "plan_id")
        aid = self._validate_segment(action_id, "action_id") if action_id else "-"
        proj = self.project_number or self.project_id
        path = (f"/v1alpha/projects/{proj}/locations/{self.location}/instances/{self.customer_id}"
                f"/remediationPlans/{pid}/remediationActions/{aid}/remediationActionExecutions")
        params: Dict[str, Any] = {}
        if include_all_executions:
            params["includeAllExecutions"] = True
        if page_size:
            params["pageSize"] = int(page_size)
        return self._expect_dict(self._request("GET", path, params=params or None),
                                 "list_remediation_action_executions")

    def get_remediation_action(self, plan_id: str, action_id: str) -> Dict[str, Any]:
        """Fetches an individual remediation action from a remediation plan.

        Args:
            plan_id: The remediation plan ID or resource path.
            action_id: The remediation action ID or resource path.

        Returns:
            Dict containing the action details.
        """
        raw_plan_id = str(plan_id).split("/")[-1]
        raw_action_id = str(action_id).split("/")[-1]
        plan_id_clean = urllib.parse.quote(raw_plan_id, safe="")
        action_id_clean = urllib.parse.quote(raw_action_id, safe="")
        proj = self.project_number or self.project_id
        path = f"/v1alpha/projects/{proj}/locations/{self.location}/instances/{self.customer_id}/remediationPlans/{plan_id_clean}/remediationActions/{action_id_clean}"
        res = self._request("GET", path)
        if not isinstance(res, dict):
            raise RuntimeError(f"Failed to get remediation action {action_id} for plan {plan_id}: invalid response {type(res)}.")
        return res

    def list_alert_entities(
        self,
        alert_name: str,
        page_token: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Lists all involved entities for a specific alert (auto-paginated)."""
        clean_name = self._resolve_instance_resource(
            alert_name, "cases", allow_nested_collections=("caseAlerts",)
        )
        path = f"/v1alpha/{clean_name}/involvedEntities"
        return self._paginate_list_field(
            path, "involvedEntities", "list_alert_entities", page_token=page_token
        )

    def add_case_alert_entity(
        self,
        case_id: str,
        case_alert_id: str,
        identifier: str,
        entity_type: str = "IP",
    ) -> Dict[str, Any]:
        """Manually attaches an involved entity to a specific case alert."""
        if not identifier or not str(identifier).strip():
            raise ValueError("Entity identifier cannot be empty.")
        clean_case_id = self._encode_segment(case_id, "case_id")
        clean_alert_id = self._encode_segment(case_alert_id, "case_alert_id")
        path = (
            f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/"
            f"cases/{clean_case_id}/caseAlerts/{clean_alert_id}/involvedEntities"
        )
        body = {
            "identifier": str(identifier).strip(),
            "type": str(entity_type).strip(),
        }
        res = self._request("POST", path, body=body)
        return self._expect_dict(res, "add_case_alert_entity")

    def search_unique_entities(
        self,
        filter_expr: Optional[str] = None,
        page_size: int = 50,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Searches or lists unique entities across the SecOps instance."""
        path = (
            f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/"
            f"uniqueEntities"
        )
        params: Dict[str, Any] = {"pageSize": min(page_size, 500)}
        if filter_expr and str(filter_expr).strip():
            params["filter"] = str(filter_expr).strip()
        if page_token and str(page_token).strip():
            params["pageToken"] = str(page_token).strip()
        res = self._request("GET", path, params=params)
        return self._expect_dict(res, "search_unique_entities")

    def list_case_comments(
        self,
        case_id: str,
        page_token: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Lists all comments associated with a case (auto-paginated)."""
        case_id_clean = self._encode_segment(case_id, "case_id")
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/cases/{case_id_clean}/caseComments"
        return self._paginate_list_field(
            path, "caseComments", "list_case_comments", page_token=page_token
        )

    def create_case_comment(self, case_id: str, comment: str) -> Dict[str, Any]:
        """Posts a new comment to a case and returns the confirmed comment record."""
        if not comment or not comment.strip():
            raise ValueError("Comment text cannot be empty.")
        case_id_clean = self._encode_segment(case_id, "case_id")
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/cases/{case_id_clean}/caseComments"
        body = {"comment": comment.strip()}
        res = self._request("POST", path, body=body)
        if not isinstance(res, dict) or "name" not in res:
            raise RuntimeError(f"Failed to post comment to case {case_id}: invalid provider response.")
        return res

    def list_case_wall_records(
        self,
        case_id: str,
        page_size: int = 50,
        page_token: Optional[str] = None,
        filter_str: Optional[str] = None,
        order_by: str = "createTime desc",
    ) -> Dict[str, Any]:
        """Lists activity records from the case activity wall."""
        raw_case_id = self._validate_segment(case_id, "case_id")
        case_id_clean = self._encode_segment(case_id, "case_id")
        query_params = {
            "pageSize": str(page_size),
            "orderBy": order_by,
        }
        if filter_str:
            query_params["filter"] = filter_str
        else:
            if not re.fullmatch(r"[A-Za-z0-9_-]+", raw_case_id):
                raise ValueError(f"Invalid case_id for filter: {case_id!r}")
            query_params["filter"] = f"caseId = {raw_case_id}"

        if page_token:
            query_params["pageToken"] = page_token

        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/cases/{case_id_clean}/caseWallRecords"
        res = self._request("GET", path, params=query_params)
        return self._expect_dict(res, "list_case_wall_records")

    def search_cases(
        self,
        query_text: str = "",
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        tags: Optional[List[str]] = None,
        priorities: Optional[List[str]] = None,
        stages: Optional[List[str]] = None,
        environments: Optional[List[str]] = None,
        assigned_users: Optional[List[str]] = None,
        is_important: Optional[bool] = None,
        page_size: int = 50,
        page_number: int = 0,
    ) -> Dict[str, Any]:
        """Executes free-form and multi-facet search across SOAR cases."""
        now = datetime.now(timezone.utc)
        if end_time is None:
            end_time = now
        if start_time is None:
            start_time = end_time - timedelta(days=30)

        start_str = start_time.strftime("%Y-%m-%dT%H:%M:%S.000Z")
        end_str = end_time.strftime("%Y-%m-%dT%H:%M:%S.999Z")

        payload: Dict[str, Any] = {
            "startTime": start_str,
            "endTime": end_str,
            "title": query_text or "",
            "tags": tags or [],
            "ruleGenerator": [],
            "caseSource": [],
            "stage": stages or [],
            "environments": environments or [],
            "assignedUsers": assigned_users or [],
            "products": [],
            "ports": [],
            "categoryOutcomes": [],
            "importance": [is_important] if is_important is not None else [],
            "priorities": priorities or [],
            "incident": [],
            "timeRangeFilter": "CUSTOM",
            "paging": {"pageSize": page_size, "requestedPage": page_number},
            "pageSize": page_size,
            "requestedPage": page_number,
        }

        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/legacySearches:legacyCaseSearchEverything"
        res = self._request("POST", path, body=payload)
        return self._expect_dict(res, "search_cases")

    def get_case_filter_values(
        self,
        filter_type: str,
        search_term: str = "",
        limit: int = 20,
    ) -> List[str]:
        """Retrieves facet filter suggestions for cases (ENVIRONMENTS, TAGS, etc.)."""
        payload = {
            "typeOfFilter": filter_type,
            "numberOfValuesToReturn": limit,
            "searchTerm": search_term,
        }
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/legacySearches:legacyGetCasesFilterValues"
        res = self._request("POST", path, body=payload)
        return self._expect_list_field(res, "payload", "get_case_filter_values")

    def list_investigations(
        self,
        page_size: int = 100,
        page_token: Optional[str] = None,
        filter: Optional[str] = None,
        order_by: Optional[str] = "start_time desc",
    ) -> Dict[str, Any]:
        """Lists Gemini Triage & Investigation Agent (TINA) investigations."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/investigations"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        if filter:
            params["filter"] = filter
        if order_by:
            params["orderBy"] = order_by
        return self._request("GET", path, params=params)

    def get_investigation(self, investigation_id: str) -> Dict[str, Any]:
        """Retrieves a specific Gemini TINA investigation report by ID or resource name."""
        clean_id = self._encode_segment(investigation_id, "investigation_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/investigations/{clean_id}"
        return self._request("GET", path)

    def trigger_investigation(self, alert_id: str) -> Dict[str, Any]:
        """Starts a manual Triage Agent investigation (``investigations:trigger``).

        Verified live 2026-12-31: returns the investigation in STATUS_PENDING with
        triggerType AGENT_MANUAL; it completed in ~72 s and wrote TRIAGE_AGENT feedback
        (its investigation ID) onto the SIEM alert.
        """
        clean = self._validate_segment(alert_id, "alert_id")
        path = (f"/v1alpha/projects/{self.project_number}/locations/{self.location}"
                f"/instances/{self.customer_id}/investigations:trigger")
        return self._expect_dict(self._request("POST", path, body={"alertId": clean}), "trigger_investigation")

    def fetch_enrichment_actions(self, siem_alert_id: str, view: Optional[str] = None) -> Dict[str, Any]:
        """Enrichment actions available for a SIEM alert (``enrichmentAgent:fetchActions``).

        Verified live 2026-12-31: returns ``integrations`` (integration, integrationInstance,
        displayName, description, actions[displayName, description, parameters, entityTypes]),
        limited to enrichment actions configured in the alert's environment.
        """
        clean = self._validate_segment(siem_alert_id, "siem_alert_id")
        path = (f"/v1alpha/projects/{self.project_number}/locations/{self.location}"
                f"/instances/{self.customer_id}/enrichmentAgent:fetchActions")
        params: Dict[str, Any] = {"siemAlertId": clean}
        if view:
            params["view"] = view
        return self._expect_dict(self._request("GET", path, params=params), "fetch_enrichment_actions")

    def fetch_enrichment_alert_data(self, siem_alert_id: str) -> Dict[str, Any]:
        """Alert context used by the enrichment agent (``enrichmentAgent:fetchAlertData``).

        Verified live 2026-12-31: returns caseAlert, entities (entityType, entityId, ...),
        events, comments and alertStatus.
        """
        clean = self._validate_segment(siem_alert_id, "siem_alert_id")
        path = (f"/v1alpha/projects/{self.project_number}/locations/{self.location}"
                f"/instances/{self.customer_id}/enrichmentAgent:fetchAlertData")
        return self._expect_dict(self._request("GET", path, params={"siemAlertId": clean}),
                                 "fetch_enrichment_alert_data")

    def execute_enrichment_actions(self, siem_alert_id: str, actions: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Runs enrichment actions on a SIEM alert (``enrichmentAgent:executeActions``).

        Verified live 2026-12-31: synchronous; returns ``results`` with status COMPLETED or
        FAULTED, message, resultValue, resultJson (a string, cut at 100,000 characters),
        resultEntitiesDelta and actionResultId.
        """
        clean = self._validate_segment(siem_alert_id, "siem_alert_id")
        path = (f"/v1alpha/projects/{self.project_number}/locations/{self.location}"
                f"/instances/{self.customer_id}/enrichmentAgent:executeActions")
        return self._expect_dict(self._request("POST", path, body={"siemAlertId": clean, "actions": actions}),
                                 "execute_enrichment_actions")

    def get_siem_alert(self, alert_id: str) -> Dict[str, Any]:
        """Fetches a SIEM alert by ``de_`` ID (``legacy:legacyGetAlert``); returns the ``alert`` object.

        Used for the detection's UDM events (``collectionElements``). Verified live
        2026-12-31: full enriched UDM events for curated (``ur_``) and custom (``ru_``) rules.
        """
        clean = self._validate_segment(alert_id, "alert_id")
        path = (f"/v1alpha/projects/{self.project_number}/locations/{self.location}"
                f"/instances/{self.customer_id}/legacy:legacyGetAlert")
        res = self._expect_dict(self._request("GET", path, params={"alertId": clean}), "get_siem_alert")
        alert = res.get("alert")
        if not isinstance(alert, dict):
            raise ValueError(f"legacyGetAlert returned no alert object for {clean}")
        return alert

    def get_alert_latest_investigation(self, alert_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves the latest Gemini TINA investigation associated with a specific alert ID."""
        clean_alert_id = self._escape_filter_literal(
            self._validate_segment(alert_id, "alert_id"), "alert_id", quote='"'
        )
        filter_expr = f'alert_id = "{clean_alert_id}"'
        res = self.list_investigations(page_size=1, filter=filter_expr, order_by="start_time desc")
        investigations = res.get("investigations", [])
        if investigations:
            return investigations[0]
        return None
