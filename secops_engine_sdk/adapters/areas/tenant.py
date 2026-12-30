"""Google SecOps adapter: Tenant settings, preview features, data RBAC, enrichment, agent settings."""

from typing import Any, Dict, List, Optional


from secops_engine_sdk.adapters._transport import (
    AdapterTransport,
)


class TenantApi(AdapterTransport):
    """Tenant settings, preview features, data RBAC, enrichment, agent settings."""

    # -------------------------------------------------------------------------
    # Milestone 5.10: SIEM Settings, Feeds, Pipelines & Feed Schemas Methods
    # -------------------------------------------------------------------------

    def get_managed_domain_settings(self) -> Dict[str, Any]:
        """Retrieves approved email domains for report deliveries and alerts."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/managedDomainSettings"
        return self._request("GET", path)

    # --------------------------------------------------------------------------
    # Milestone 5.12: SIEM Settings - Preview Features & Data RBAC
    # --------------------------------------------------------------------------

    def list_preview_features(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists tenant preview features and enablement states."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/features"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_preview_feature(self, feature_id: str) -> Dict[str, Any]:
        """Retrieves specific preview feature configuration."""
        clean_id = self._encode_segment(feature_id, "feature_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/features/{clean_id}"
        return self._request("GET", path)

    def list_data_access_scopes(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists tenant Data Access Scopes (Data RBAC)."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/dataAccessScopes"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_data_access_scope(self, scope_id: str) -> Dict[str, Any]:
        """Retrieves specific Data Access Scope deep configuration."""
        clean_id = self._encode_segment(scope_id, "scope_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/dataAccessScopes/{clean_id}"
        return self._request("GET", path)

    def list_data_access_labels(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists tenant Data Access Labels (UDM query expressions)."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/dataAccessLabels"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_data_access_label(self, label_id: str) -> Dict[str, Any]:
        """Retrieves specific Data Access Label deep configuration."""
        clean_id = self._encode_segment(label_id, "label_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/dataAccessLabels/{clean_id}"
        return self._request("GET", path)

    # -------------------------------------------------------------------------
    # Milestone 5.13: Remaining SIEM Settings & Enrichment Controls
    # -------------------------------------------------------------------------

    def get_enrichment_combination(self) -> Dict[str, Any]:
        """Retrieves available entity enrichment combinations."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/enrichmentCombination"
        return self._request("GET", path)

    def list_enrichment_controls(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists deployed enrichment controls."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/enrichmentControls"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_enrichment_control(self, control_id: str) -> Dict[str, Any]:
        """Retrieves specific deployed enrichment control configuration."""
        clean_id = self._encode_segment(control_id, "control_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/enrichmentControls/{clean_id}"
        return self._request("GET", path)

    def get_agent_settings(self) -> Dict[str, Any]:
        """Retrieves Gemini Triage & Investigation Agent settings."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/agentSettings"
        return self._request("GET", path)

    def get_risk_config(self) -> Dict[str, Any]:
        """Retrieves UEBA entity risk scoring configuration."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/riskConfig"
        return self._request("GET", path)

    def get_tenant_instance(self) -> Dict[str, Any]:
        """Retrieves root tenant instance details and configuration."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}"
        res = self._expect_dict(self._request("GET", path), "get_tenant_instance")
        # Learn canonical numeric project_number from verified server response if unset.
        res_name = str(res.get("name") or "").strip().lstrip("/")
        parts = res_name.split("/")
        if (
            len(parts) >= 6
            and parts[0] == "projects"
            and parts[1].isdigit()
            and parts[5] == str(self.customer_id)
            and not str(self.project_number or "").isdigit()
        ):
            self.project_number = parts[1]
            if getattr(self, "config", None) is not None:
                self.config.project_number = parts[1]
        return res

    def get_context_agent_settings(self) -> Dict[str, Any]:
        """Fetches moduleSettings/ContextAgent/properties (Enabled, EnvironmentsConfigJson, etc.)."""
        path = (
            f"/v1alpha/projects/{self.project_number}/locations/{self.location}"
            f"/instances/{self.customer_id}/moduleSettings/ContextAgent/properties"
        )
        return self._request("GET", path)

    def update_context_agent_settings(self, properties: List[Dict[str, str]]) -> Dict[str, Any]:
        """Batch-updates moduleSettings/ContextAgent/properties via properties:batchUpdate."""
        path = (
            f"/v1alpha/projects/{self.project_number}/locations/{self.location}"
            f"/instances/{self.customer_id}/moduleSettings/ContextAgent/properties:batchUpdate"
        )
        requests_payload = [
            {"moduleSettingsProperty": {"name": str(p["name"]), "value": str(p["value"])}}
            for p in properties
        ]
        return self._request("POST", path, body={"requests": requests_payload})
