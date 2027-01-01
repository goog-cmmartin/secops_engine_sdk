"""Google SecOps adapter: Detection rules, revisions, deployments, execution errors."""

from typing import Any, Dict, List, Optional


from secops_engine_sdk.adapters._transport import (
    AdapterTransport,
)


class RulesApi(AdapterTransport):
    """Detection rules, revisions, deployments, execution errors."""

    # -------------------------------------------------------------------------
    # Chronicle SIEM Detection Rules (projects.locations.instances.rules)
    # -------------------------------------------------------------------------

    def list_rules(
        self,
        page_size: int = 100,
        page_token: Optional[str] = None,
        filter_expr: Optional[str] = None,
        view: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists custom YARA-L detection rules in Chronicle SIEM."""
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/rules"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        if filter_expr:
            params["filter"] = filter_expr
        if view:
            params["view"] = view
        return self._request("GET", path, params=params)

    def get_rule(
        self,
        rule_id_or_name: str,
        view: str = "FULL",
    ) -> Dict[str, Any]:
        """Retrieves full details of a custom Chronicle SIEM detection rule."""
        res_name = self._resolve_instance_resource(rule_id_or_name, "rules")
        path = f"/v1alpha/{res_name}"
        params = {"view": view} if view else None
        return self._request("GET", path, params=params)

    def verify_rule_text(self, rule_text: str) -> Dict[str, Any]:
        """Validates/compiles YARA-L 2.0 rule text against the Chronicle compiler."""
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}:verifyRuleText"
        body = {"ruleText": rule_text}
        return self._request("POST", path, body=body)

    def create_rule(self, rule_text: str) -> Dict[str, Any]:
        """Creates a new YARA-L detection rule in Chronicle SIEM."""
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/rules"
        body = {"text": rule_text}
        return self._request("POST", path, body=body)

    def patch_rule(
        self,
        rule_id_or_name: str,
        rule_text: str,
        update_mask: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Updates a custom detection rule with new YARA-L text."""
        res_name = self._resolve_instance_resource(rule_id_or_name, "rules")
        path = f"/v1alpha/{res_name}"
        body = {
            "name": res_name,
            "text": rule_text,
        }
        params: Dict[str, Any] = {}
        if update_mask:
            params["updateMask"] = update_mask
        else:
            params["updateMask"] = "text"
        return self._request("PATCH", path, params=params, body=body)

    def delete_rule(self, rule_id_or_name: str) -> Dict[str, Any]:
        """Deletes a custom detection rule from Chronicle SIEM."""
        res_name = self._resolve_instance_resource(rule_id_or_name, "rules")
        path = f"/v1alpha/{res_name}"
        return self._request("DELETE", path)

    def list_rule_revisions(
        self,
        rule_id_or_name: str,
        page_size: int = 100,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists all revisions/version history of a custom detection rule."""
        res_name = self._resolve_instance_resource(rule_id_or_name, "rules")
        path = f"/v1alpha/{res_name}:listRevisions"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def list_rule_deployments(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists rule deployments across all detection rules in Chronicle SIEM."""
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/rules/-/deployments"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_rule_deployment(self, rule_id_or_name: str) -> Dict[str, Any]:
        """Gets deployment, frequency, and alerting status for a detection rule."""
        res_name = self._resolve_instance_resource(
            rule_id_or_name, "rules", strip_trailing_segment="deployment"
        )
        path = f"/v1alpha/{res_name}/deployment"
        return self._request("GET", path)

    def update_rule_deployment(
        self,
        rule_id_or_name: str,
        enabled: Optional[bool] = None,
        alerting: Optional[bool] = None,
        run_frequency: Optional[str] = None,
        update_mask: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Updates deployment properties (enabled, alerting, runFrequency) of a rule."""
        res_name = self._resolve_instance_resource(
            rule_id_or_name, "rules", strip_trailing_segment="deployment"
        )
        deployment_name = f"{res_name}/deployment"
        path = f"/v1alpha/{deployment_name}"

        body: Dict[str, Any] = {"name": deployment_name}
        mask_parts = []
        if enabled is not None:
            body["enabled"] = enabled
            mask_parts.append("enabled")
        if alerting is not None:
            body["alerting"] = alerting
            mask_parts.append("alerting")
        if run_frequency is not None:
            body["runFrequency"] = run_frequency
            mask_parts.append("runFrequency")

        params: Dict[str, Any] = {}
        if update_mask:
            params["updateMask"] = update_mask
        elif mask_parts:
            params["updateMask"] = ",".join(mask_parts)

        return self._request("PATCH", path, params=params if params else None, body=body)

    def list_rule_execution_errors(
        self,
        rule_id_or_name: Optional[str] = None,
        page_size: int = 100,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists runtime / execution errors for Chronicle detection rules."""
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/ruleExecutionErrors"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        if rule_id_or_name:
            if "curatedRules/" in rule_id_or_name:
                filter_key = "curated_rule"
                full_name = self._resolve_instance_resource(
                    rule_id_or_name, "curatedRules", use_project_number=True
                )
            else:
                filter_key = "rule"
                full_name = self._resolve_instance_resource(rule_id_or_name, "rules")
            params["filter"] = f'{filter_key} = "{full_name}"'
        return self._request("GET", path, params=params)

    def list_rule_detections(
        self,
        rule_id: str,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        list_basis: Optional[str] = None,
        alert_state: Optional[str] = None,
        page_size: int = 100,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """One page of ``legacy:legacySearchDetections`` for a custom rule.

        ``rule_id`` is ``ru_<uuid>``, optionally ``@v_<s>_<ns>`` (one version) or
        ``@-`` (all versions). Curated ``ur_`` IDs are rejected by the server (400);
        an unknown rule is 404. Server page size is at most 100.
        """
        path = (
            f"/v1alpha/projects/{self.project_number}/locations/{self.location}"
            f"/instances/{self.customer_id}/legacy:legacySearchDetections"
        )
        params: Dict[str, Any] = {"rule_id": rule_id, "pageSize": int(page_size)}
        if start_time:
            params["startTime"] = start_time
        if end_time:
            params["endTime"] = end_time
        if list_basis:
            params["listBasis"] = list_basis
        if alert_state:
            params["alertState"] = alert_state
        if page_token:
            params["pageToken"] = page_token
        return self._expect_dict(self._request("GET", path, params=params), "list_rule_detections")

    # -------------------------------------------------------------------------
    # Detection Engineering (generation calls are slow: verified live 2026-12-31,
    # TDO about 20 s, synthetic events about 135 s, rules about 90 s)
    # -------------------------------------------------------------------------

    DE_TIMEOUT_S = 600.0

    def _de_instance(self) -> str:
        return f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}"

    def generate_threat_detection_opportunity(self, threat: str) -> Dict[str, Any]:
        """``:generateThreatDetectionOpportunity`` -> ``threatDetectionOpportunities``."""
        return self._expect_dict(self._request("POST", f"{self._de_instance()}:generateThreatDetectionOpportunity",
                                               body={"threat": threat}, timeout=self.DE_TIMEOUT_S),
                                 "generate_threat_detection_opportunity")

    def generate_synthetic_events(self, tdo: Dict[str, Any]) -> Dict[str, Any]:
        """``:generateSyntheticEvents`` -> ``syntheticEvents`` (rawLog base64, udm, udmJson)."""
        return self._expect_dict(self._request("POST", f"{self._de_instance()}:generateSyntheticEvents",
                                               body={"threatDetectionOpportunity": tdo}, timeout=self.DE_TIMEOUT_S),
                                 "generate_synthetic_events")

    def evaluate_rule_coverage_long_running(self, tdo_id: str, udms_json: List[str],
                                            exclude_composite: bool = False) -> Dict[str, Any]:
        """``:evaluateRuleCoverageLongRunning`` -> Operation. Ingests the events into the tenant for evaluation.

        The synchronous ``:evaluateRuleCoverage`` is deprecated (live: 400 "use
        EvaluateRuleCoverageLongRunning instead").
        """
        body: Dict[str, Any] = {"threatDetectionOpportunityEvents": [
            {"threatDetectionOpportunityId": tdo_id, "udmsJson": list(udms_json)}]}
        if exclude_composite:
            body["excludeCompositeCoverage"] = True
        return self._expect_dict(self._request("POST", f"{self._de_instance()}:evaluateRuleCoverageLongRunning",
                                               body=body, timeout=self.DE_TIMEOUT_S),
                                 "evaluate_rule_coverage_long_running")

    def get_long_running_operation(self, name: str) -> Dict[str, Any]:
        """Gets a long-running operation by its full resource name."""
        clean = str(name or "").strip().lstrip("/")
        if "/operations/" not in clean or ".." in clean:
            raise ValueError(f"Not an operation resource name: {name!r}")
        return self._expect_dict(self._request("GET", f"/v1alpha/{clean}", timeout=60.0), "get_long_running_operation")

    def generate_rules(self, tdo: Dict[str, Any]) -> Dict[str, Any]:
        """``:generateRules`` -> ``generatedRules`` (ruleText, feedbackId)."""
        return self._expect_dict(self._request("POST", f"{self._de_instance()}:generateRules",
                                               body={"threatDetectionOpportunity": tdo}, timeout=self.DE_TIMEOUT_S),
                                 "generate_rules")

    # -------------------------------------------------------------------------
    # Retrohunts (public v1): run a rule version over historical data
    # -------------------------------------------------------------------------

    def _v1_rule_path(self, rule_id: str) -> str:
        rid = self._encode_segment(rule_id, "rule_id")
        return f"/v1/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/rules/{rid}"

    def create_retrohunt(self, rule_id: str, start_time: str, end_time: str) -> Dict[str, Any]:
        """Starts a retrohunt (long-running operation ``operations/oh_<id>``)."""
        body = {"processInterval": {"startTime": start_time, "endTime": end_time}}
        res = self._request("POST", f"{self._v1_rule_path(rule_id)}/retrohunts", body=body)
        return res if isinstance(res, dict) else {}

    def get_retrohunt(self, rule_id: str, retrohunt_id: str) -> Dict[str, Any]:
        rh = self._encode_segment(retrohunt_id, "retrohunt_id")
        res = self._request("GET", f"{self._v1_rule_path(rule_id)}/retrohunts/{rh}")
        return res if isinstance(res, dict) else {}

    def list_retrohunts(self, rule_id: str, page_size: int = 50, page_token: Optional[str] = None) -> Dict[str, Any]:
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        res = self._request("GET", f"{self._v1_rule_path(rule_id)}/retrohunts", params=params)
        return res if isinstance(res, dict) else {}
