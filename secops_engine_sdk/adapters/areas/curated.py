"""Google SecOps adapter: Content packs, curated rule sets, featured content, findings refinements."""

import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional


from secops_engine_sdk.engine.parsing import parse_id_list
from secops_engine_sdk.adapters._transport import (
    AdapterTransport,
    SecOpsApiError,
)


class CuratedDetectionsApi(AdapterTransport):
    """Content packs, curated rule sets, featured content, findings refinements."""

    # ==========================================================================
    # Milestone 5.6: Content Hub (Marketplace) - Content Packs Methods
    # ==========================================================================

    def list_content_packs(
        self,
        query_filter: Optional[str] = None,
        page_size: int = 100,
        expand: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists Content Packs from Content Hub Marketplace with optional expands and filter."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/contentHub/contentPacks"
        params: Dict[str, Any] = {
            "pageSize": page_size,
            "expand": expand or "playbooks,testCases,connectorInstances,connectorDefinitions,integrations,detectionRules,searchQueries,dashboards,ruleSets",
        }
        if query_filter:
            params["filter"] = query_filter
        res = self._request("GET", path, params=params)
        return self._expect_dict(res, "list_content_packs")

    def get_content_pack(
        self,
        pack_id: str,
        expand: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Retrieves a specific Content Pack from Content Hub by identifier or resource name."""
        # Strip resource name prefix if passed
        clean_id = self._encode_segment(pack_id, "pack_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/contentHub/contentPacks/{clean_id}"
        params: Dict[str, Any] = {
            "expand": expand or "playbooks,testCases,connectorInstances,connectorDefinitions,integrations,detectionRules,searchQueries,dashboards,ruleSets",
        }
        res = self._request("GET", path, params=params)
        return self._expect_dict(res, "get_content_pack")

    # --- Milestone 5.7: Curated Detections Methods ---

    def list_curated_ruleset_categories(self) -> Dict[str, Any]:
        """Lists all Curated Rule Set categories."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/curatedRuleSetCategories"
        res = self._request("GET", path)
        return self._expect_dict(res, "list_curated_ruleset_categories")

    def list_curated_rulesets(
        self,
        category_id: Optional[str] = None,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists Curated Rule Sets across all categories or within a specific category."""
        cat_token = (
            self._encode_segment(category_id, "category_id", allow_wildcard=True)
            if category_id
            else "-"
        )
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/curatedRuleSetCategories/{cat_token}/curatedRuleSets"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        res = self._request("GET", path, params=params)
        return self._expect_dict(res, "list_curated_rulesets")

    def get_curated_ruleset(self, ruleset_id_or_name: str) -> Dict[str, Any]:
        """Gets one Curated Rule Set by ID (category wildcard ``-``) or full resource name."""
        clean = ruleset_id_or_name.strip()
        if clean.startswith("projects/"):
            res_name = self._resolve_instance_resource(
                clean,
                "curatedRuleSetCategories",
                use_project_number=True,
                allow_nested_collections=("curatedRuleSets",),
            )
            path = f"/v1alpha/{res_name}"
        else:
            if "/" in clean or clean in ("", ".", "..", "-") or any(c.isspace() for c in clean):
                raise ValueError(f"Invalid curated ruleset ID '{ruleset_id_or_name}'.")
            path = (
                f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}"
                f"/curatedRuleSetCategories/-/curatedRuleSets/{urllib.parse.quote(clean, safe='@._-')}"
            )
        return self._request("GET", path)

    def list_curated_ruleset_deployments(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists precision deployments (enabled/alerting) of every Curated Rule Set in one call.

        Uses the ``-`` wildcard for category and rule set:
        ``curatedRuleSetCategories/-/curatedRuleSets/-/curatedRuleSetDeployments``.
        """
        path = (
            f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}"
            "/curatedRuleSetCategories/-/curatedRuleSets/-/curatedRuleSetDeployments"
        )
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def get_curated_ruleset_deployments(self, curated_ruleset_name: str) -> Dict[str, Any]:
        """Retrieves deployment states (broad/precise, enabled, alerting) for a Curated Rule Set."""
        clean_name = curated_ruleset_name.strip()
        if not clean_name.startswith("projects/"):
            # If a simple ID was given, we cannot reliably reconstruct full path without category
            raise ValueError(f"Full resource name required for deployment status: '{curated_ruleset_name}'")
        clean_name = self._resolve_instance_resource(
            clean_name,
            "curatedRuleSetCategories",
            use_project_number=True,
            allow_nested_collections=("curatedRuleSets",),
        )
        path = f"/v1alpha/{clean_name}/curatedRuleSetDeployments"
        res = self._request("GET", path)
        return self._expect_dict(res, "get_curated_ruleset_deployments")

    def update_curated_ruleset_deployment(
        self,
        deployment_name: str,
        enabled: Optional[bool] = None,
        alerting: Optional[bool] = None,
        sync_rules: bool = True,
    ) -> Dict[str, Any]:
        """Updates enabled and/or alerting states for a Curated Rule Set precision deployment."""
        clean_name = deployment_name.strip()
        if not clean_name.startswith("projects/"):
            raise ValueError(f"Full resource name required for deployment update: '{deployment_name}'")
        clean_name = self._resolve_instance_resource(
            clean_name,
            "curatedRuleSetCategories",
            use_project_number=True,
            allow_nested_collections=("curatedRuleSets", "curatedRuleSetDeployments"),
        )

        path = f"/v1alpha/{clean_name}"
        body: Dict[str, Any] = {"name": clean_name}
        mask_fields: List[str] = []
        if enabled is not None:
            body["enabled"] = enabled
            mask_fields.append("enabled")
        if alerting is not None:
            body["alerting"] = alerting
            mask_fields.append("alerting")

        if not mask_fields:
            raise ValueError("At least one field ('enabled' or 'alerting') must be specified for update")

        params: Dict[str, Any] = {
            "updateMask": ",".join(mask_fields),
        }
        if not sync_rules:
            params["ruleSetDeploymentSyncDisabled"] = True

        res = self._request("PATCH", path, params=params, body=body)
        if isinstance(res, dict):
            return res
        return {}

    def batch_update_curated_ruleset_deployments(
        self,
        requests: List[Dict[str, Any]],
        parent: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Updates multiple Curated Rule Set deployments in a single batch request."""
        if not parent:
            parent = f"projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/curatedRuleSetCategories/-/curatedRuleSets/-"
        else:
            parent = parent.strip()
            if any(c in parent for c in ("?", "#", "\\")) or any(p in ("", ".", "..") for p in parent.split("/")):
                raise ValueError(f"Invalid parent resource name: {parent!r}")
        path = f"/v1alpha/{parent}/curatedRuleSetDeployments:batchUpdate"
        body = {"requests": requests}
        res = self._request("POST", path, body=body)
        if isinstance(res, dict):
            return res
        return {"deployments": []}

    def list_curated_rules(self, page_size: int = 1000, page_token: Optional[str] = None) -> Dict[str, Any]:
        """Lists Google-curated individual rules (one page; the endpoint has no filter)."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/curatedRules"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        res = self._request("GET", path, params=params)
        return self._expect_dict(res, "list_curated_rules")

    def get_featured_content_rule(self, rule_id: str) -> Dict[str, Any]:
        """Retrieves a Curated Rule and its executable YARA-L logic from Content Hub."""
        clean_id = self._escape_filter_literal(
            self._validate_segment(rule_id, "rule_id"), "rule_id", quote='"'
        )
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/contentHub/featuredContentRules"
        params = {"filter": f'rule_id:"{clean_id}"'}
        res = self._request("GET", path, params=params)
        items = self._expect_list_field(res, "featuredContentRules", "get_featured_content_rule")
        if items and isinstance(items[0], dict):
            return items[0]
        raise SecOpsApiError(404, f"Featured content rule '{clean_id}' not found in Content Hub.")

    def list_featured_content_rules(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
        filter_expr: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists Curated Rules and their executable YARA-L logic from Content Hub Marketplace."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/contentHub/featuredContentRules"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        if filter_expr:
            params["filter"] = filter_expr
        res = self._request("GET", path, params=params)
        return self._expect_dict(res, "list_featured_content_rules")

    def count_curated_ruleset_detections(
        self,
        start_time: str,
        end_time: str,
        timeout: Optional[float] = 120.0,
    ) -> Dict[str, Any]:
        """Aggregates detection firing counts for each curated rule set over a time window."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}:countAllCuratedRuleSetDetections"
        body = {
            "interval": {
                "startTime": start_time,
                "endTime": end_time,
            }
        }
        res = self._request("POST", path, body=body, timeout=timeout)
        return self._expect_dict(res, "count_curated_ruleset_detections")

    def get_tenant_rule_metrics(self) -> Dict[str, Any]:
        """Retrieves tenant-wide rule counts and chronicle rules quota usage."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/legacy:legacyGetRuleCounts"
        res = self._request("GET", path)
        return self._expect_dict(res, "get_tenant_rule_metrics")

    # --- Findings Refinements & Detection Tuning ---

    def list_findings_refinements(
        self,
        page_size: int = 100,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists tenant UDM findings refinements and detection exclusions."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/findingsRefinements"
        params: Dict[str, Any] = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        res = self._request("GET", path, params=params)
        return self._expect_dict(res, "list_findings_refinements")

    def get_findings_refinement(self, refinement_id: str) -> Dict[str, Any]:
        """Retrieves details of a specific UDM findings refinement exclusion."""
        clean_id = self._encode_segment(refinement_id, "refinement_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/findingsRefinements/{clean_id}"
        return self._request("GET", path)

    def create_findings_refinement(
        self,
        display_name: str,
        query: str,
        curated_rule_ids: Optional[List[str]] = None,
        refinement_type: str = "DETECTION_EXCLUSION",
    ) -> Dict[str, Any]:
        """Creates a new UDM findings refinement detection exclusion."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/findingsRefinements"
        body: Dict[str, Any] = {
            "displayName": display_name,
            "query": query,
            "type": refinement_type,
        }
        curated_rule_ids = parse_id_list(curated_rule_ids, "curated_rule_ids")
        if curated_rule_ids:
            formatted_rules = [
                self._resolve_instance_resource(
                    r,
                    "curatedRules",
                    use_project_number=True,
                    enforce_tenant_match=False,
                )
                for r in curated_rule_ids
            ]
            body["detectionExclusionApplication"] = {"curatedRules": formatted_rules}
        return self._request("POST", path, body=body)

    def delete_findings_refinement(self, refinement_id: str) -> Dict[str, Any]:
        """Deletes an active UDM findings refinement exclusion."""
        res_name = self._resolve_instance_resource(
            refinement_id, "findingsRefinements", use_project_number=True
        )
        path = f"/v1alpha/{res_name}"
        return self._request("DELETE", path)

    def test_findings_refinement(
        self,
        curated_rule_ids: List[str],
        query: str,
        start_time: str,
        end_time: str,
        refinement_type: str = "DETECTION_EXCLUSION",
        timeout: Optional[float] = 120.0,
    ) -> List[Dict[str, Any]]:
        """Simulates and dry-runs an exclusion query against historical detections."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}:testFindingsRefinement"
        formatted_rules = [
            self._resolve_instance_resource(
                r,
                "curatedRules",
                use_project_number=True,
                enforce_tenant_match=False,
            )
            for r in parse_id_list(curated_rule_ids, "curated_rule_ids")
        ]
        body = {
            "detectionExclusionApplication": {
                "curatedRules": formatted_rules
            },
            "type": refinement_type,
            "query": query,
            "interval": {
                "startTime": start_time,
                "endTime": end_time,
            },
        }
        res = self._request("POST", path, body=body, timeout=timeout)
        if isinstance(res, list):
            return res
        if isinstance(res, dict):
            return [res] if res else []
        raise RuntimeError(
            f"Unexpected test_findings_refinement response shape: expected list or dict, got {type(res).__name__}"
        )
