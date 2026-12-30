"""Google SecOps adapter: Playbooks, integrations, jobs, marketplace integrations."""

import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional


from secops_engine_sdk.adapters._transport import (
    AdapterTransport,
)


class SoarAutomationApi(AdapterTransport):
    """Playbooks, integrations, jobs, marketplace integrations."""

    def get_playbook_menu_cards(
        self,
        playbook_types: Optional[List[str]] = None,
    ) -> List[Dict[str, Any]]:
        """Lists playbook summary cards with environment/type filter."""
        types = playbook_types or ["NESTED", "REGULAR"]
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/legacyPlaybooks:legacyGetWorkflowMenuCardsWithEnvFilter"
        res = self._request("POST", path, body={"legacyPayload": types})
        return self._expect_list_field(
            res, "payload", "get_playbook_menu_cards", accept_top_level_list=True
        )

    def get_playbook_categories(self) -> List[Dict[str, Any]]:
        """Lists all SOAR Playbook categories/folders."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/legacyPlaybooks:legacyGetWorkflowCategories"
        res = self._request("GET", path)
        return self._expect_list_field(
            res, "payload", "get_playbook_categories", accept_top_level_list=True
        )

    def get_playbook_full_info(self, workflow_identifier: str) -> Dict[str, Any]:
        """Fetches complete playbook definition by UUID identifier."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/legacyPlaybooks:legacyGetWorkflowFullInfoWithEnvFilterByIdentifier"
        res = self._expect_dict(
            self._request("GET", path, params={"workflowIdentifier": workflow_identifier}),
            "get_playbook_full_info",
        )
        if "payload" in res and isinstance(res["payload"], dict):
            return res["payload"]
        return res

    def get_playbook_stats(self, original_workflow_identifier: str) -> Dict[str, Any]:
        """Fetches execution statistics for a playbook workflow."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/legacyPlaybooks:legacyGetPlaybookStatsMap"
        res = self._expect_dict(
            self._request("POST", path, body={"originalWorkflowIdentifier": original_workflow_identifier}),
            "get_playbook_stats",
        )
        if "payload" in res and isinstance(res["payload"], dict):
            return res["payload"]
        return res

    def get_workflow_instances_cards(
        self,
        case_id: str,
        alert_identifier: str,
    ) -> List[Dict[str, Any]]:
        """Lists playbook run-instance summary cards for a specific alert.

        Wraps ``legacyPlaybooks:legacyGetWorkflowInstancesCards``. ``alert_identifier``
        is the opaque ``alertGroupIdentifier`` string associated with the alert.
        """
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/legacyPlaybooks:legacyGetWorkflowInstancesCards"
        body = {"caseId": str(case_id), "alertIdentifier": alert_identifier}
        res = self._request("POST", path, body=body)
        return self._expect_list_field(
            res, "payload", "get_workflow_instances_cards", accept_top_level_list=True
        )

    def get_workflow_instance(
        self,
        case_id: str,
        alert_identifier: str,
        definition_identifier: str,
        should_fetch_steps: bool = True,
        collapse_blocks: bool = True,
        loops_requested_iterations: Optional[List[Any]] = None,
    ) -> Dict[str, Any]:
        """Fetches the full playbook run instance (incl. step DAG) for an alert.

        Wraps ``legacyPlaybooks:legacyGetWorkflowInstance``. ``definition_identifier``
        is the playbook UUID (obtained from a workflow-instance card).
        """
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/legacyPlaybooks:legacyGetWorkflowInstance"
        body = {
            "caseId": str(case_id),
            "alertIdentifier": alert_identifier,
            "shouldFetchSteps": bool(should_fetch_steps),
            "definitionIdentifier": definition_identifier,
            "collapseBlocks": bool(collapse_blocks),
            "loopsRequestedIterations": loops_requested_iterations or [],
        }
        res = self._expect_dict(self._request("POST", path, body=body), "get_workflow_instance")
        if "payload" in res and isinstance(res["payload"], dict):
            return res["payload"]
        return res

    def save_playbook(
        self,
        playbook_payload: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Creates or updates a SOAR playbook or block workflow definition.

        Wraps ``legacyPlaybooks:legacySaveWorkflowDefinitions``. Note that the
        v1alpha REST endpoint expects the workflow definition dictionary directly
        as the top-level JSON request body (not wrapped in ``workflowDefinitions``).
        """
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/legacyPlaybooks:legacySaveWorkflowDefinitions"
        res = self._request("POST", path, body=playbook_payload)
        if isinstance(res, dict) and "payload" in res and isinstance(res["payload"], dict):
            return res["payload"]
        elif isinstance(res, dict):
            return res
        return {}

    def delete_playbooks(
        self,
        identifiers: List[str],
    ) -> Dict[str, Any]:
        """Deletes one or more SOAR playbooks by UUID identifier.

        Wraps ``legacyPlaybooks:legacyDeleteWorkflows``.
        """
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/legacyPlaybooks:legacyDeleteWorkflows"
        res = self._request("POST", path, body={"identifiers": list(identifiers)})
        if isinstance(res, dict):
            return res
        return {}

    def attach_playbook_to_alert(
        self,
        case_id: Any,
        alert_group_identifier: str,
        alert_identifier: str,
        playbook_name: str,
        playbook_identifier: Optional[str] = None,
        run_automatic: bool = True,
    ) -> Dict[str, Any]:
        """Manually attaches and starts a playbook on one alert of a case.

        Wraps ``legacyPlaybooks:legacyAttachWorkflowToCase``.
        """
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/legacyPlaybooks:legacyAttachWorkflowToCase"
        body: Dict[str, Any] = {
            "cyberCaseId": str(case_id),
            "alertGroupIdentifier": alert_group_identifier,
            "alertIdentifier": alert_identifier,
            "wfName": playbook_name,
            "shouldRunAutomatic": bool(run_automatic),
        }
        if playbook_identifier:
            body["originalWorkflowDefinitionIdentifier"] = playbook_identifier
        res = self._request("POST", path, body=body, idempotent=False)
        return self._expect_dict(res, "attach_playbook_to_alert")

    def export_playbooks(
        self,
        identifiers: List[str],
    ) -> Dict[str, Any]:
        """Exports one or more SOAR playbooks into a portable package payload.

        Wraps ``legacyPlaybooks:legacyExportWorkflows``.
        """
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/legacyPlaybooks:legacyExportWorkflows"
        res = self._request("POST", path, body={"identifiers": list(identifiers)})
        return self._expect_dict(res, "export_playbooks")

    def import_playbooks(
        self,
        blob_base64: str,
        import_as_duplicates: bool = False,
        environments_map: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Imports a base64-encoded SOAR playbook package payload.

        Wraps ``legacyPlaybooks:legacyImportWorkflows``.
        """
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/legacyPlaybooks:legacyImportWorkflows"
        body: Dict[str, Any] = {
            "blob": blob_base64,
            "importAsDuplicates": bool(import_as_duplicates),
        }
        if environments_map:
            body["environmentsMap"] = environments_map
        res = self._request("POST", path, body=body)
        if isinstance(res, dict):
            return res
        return {}

    # =========================================================================
    # Milestone 5.4: SOAR Integrations, Instances & Remote Agents API Methods
    # =========================================================================

    def list_integrations(
        self,
        filter_expr: Optional[str] = None,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Lists SOAR base integration catalog items (auto-paginated)."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/integrations"
        params: Dict[str, Any] = {"pageSize": page_size}
        if filter_expr:
            params["filter"] = filter_expr
        return self._paginate_list_field(
            path,
            "integrations",
            "list_integrations",
            params=params,
            page_token=page_token,
            accept_top_level_list=True,
        )

    def list_integration_instances(
        self,
        integration_id: Optional[str] = None,
        environment: Optional[str] = None,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Lists configured integration instances across environments or for a specific integration (auto-paginated)."""
        if integration_id:
            clean_id = urllib.parse.quote(integration_id.strip().split("/")[-1], safe="")
            path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/integrations/{clean_id}/integrationInstances"
        else:
            path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/integrations/-/integrationInstances"
        params: Dict[str, Any] = {"pageSize": page_size}
        if environment:
            esc_env = self._escape_filter_literal(environment, "environment", quote="'")
            params["filter"] = f"environment = '{esc_env}'"
        return self._paginate_list_field(
            path,
            "integrationInstances",
            "list_integration_instances",
            params=params,
            page_token=page_token,
            accept_top_level_list=True,
        )

    def get_integration_instance(
        self,
        integration_id: str,
        instance_id: str,
    ) -> Dict[str, Any]:
        """Retrieves a specific configured integration instance."""
        clean_int = urllib.parse.quote(integration_id.strip().split("/")[-1], safe="")
        clean_inst = urllib.parse.quote(instance_id.strip().split("/")[-1], safe="")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/integrations/{clean_int}/integrationInstances/{clean_inst}"
        res = self._request("GET", path)
        return self._expect_dict(res, "get_integration_instance")

    def get_integration_instance_affected_items(
        self,
        integration_id: str,
        instance_id: str,
    ) -> Dict[str, Any]:
        """Retrieves downstream playbooks and items affected by an integration instance."""
        clean_int = urllib.parse.quote(integration_id.strip().split("/")[-1], safe="")
        clean_inst = urllib.parse.quote(instance_id.strip().split("/")[-1], safe="")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/integrations/{clean_int}/integrationInstances/{clean_inst}:fetchAffectedItems"
        res = self._request("GET", path)
        return self._expect_dict(res, "get_integration_instance_affected_items")

    def delete_integration_instance(
        self,
        integration_id: str,
        instance_id: str,
    ) -> Dict[str, Any]:
        """Deletes a configured integration instance."""
        clean_int = urllib.parse.quote(integration_id.strip().split("/")[-1], safe="")
        clean_inst = urllib.parse.quote(instance_id.strip().split("/")[-1], safe="")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/integrations/{clean_int}/integrationInstances/{clean_inst}"
        res = self._request("DELETE", path)
        if isinstance(res, dict):
            return res
        return {}

    def install_marketplace_integration(
        self,
        identifier: str,
        version: Optional[str] = None,
        staging: bool = False,
        override_mapping: bool = False,
    ) -> Dict[str, Any]:
        """Installs a Marketplace Response Integration into the tenant.

        Wraps ``marketplaceIntegrations/{identifier}:install``. Installation is
        tenant-wide; it creates no integration instance and stores no credentials.

        The install RPC was observed to run longer than the default read timeout
        while still completing server-side, so it uses an extended timeout and is
        never retried.
        """
        clean_id = self._encode_segment(identifier, "identifier")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/marketplaceIntegrations/{clean_id}:install"
        body: Dict[str, Any] = {
            "staging": bool(staging),
            "overrideMapping": bool(override_mapping),
        }
        if version:
            body["version"] = str(version)
        res = self._request("POST", path, body=body, timeout=300.0, idempotent=False)
        return self._expect_dict(res, "install_marketplace_integration")

    def create_integration_instance(
        self,
        integration_id: str,
        environment: str,
        display_name: str,
        description: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Creates an integration instance scoped to one SOAR environment.

        Wraps ``integrations/{integration}/integrationInstances`` (POST). The
        response carries the full parameter list with the integration's default
        values; set parameter values afterwards with
        ``update_integration_instance_parameters``.
        """
        if not environment or not environment.strip():
            raise ValueError("environment is required to create an integration instance")
        clean_int = urllib.parse.quote(integration_id.strip().split("/")[-1], safe="")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/integrations/{clean_int}/integrationInstances"
        body: Dict[str, Any] = {
            "environment": environment,
            "displayName": display_name,
        }
        if description:
            body["description"] = description
        res = self._request("POST", path, body=body, idempotent=False)
        return self._expect_dict(res, "create_integration_instance")

    def update_integration_instance_parameters(
        self,
        integration_id: str,
        instance_id: str,
        parameters: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Replaces the parameter list of an integration instance.

        Wraps ``integrationInstances/{instance}`` (PATCH, ``updateMask=parameters``).
        ``parameters`` is the full list of parameter objects as returned by
        ``get_integration_instance``, with ``value`` edited where required.
        """
        clean_int = urllib.parse.quote(integration_id.strip().split("/")[-1], safe="")
        clean_inst = urllib.parse.quote(instance_id.strip().split("/")[-1], safe="")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/integrations/{clean_int}/integrationInstances/{clean_inst}"
        res = self._request(
            "PATCH",
            path,
            params={"updateMask": "parameters"},
            body={"parameters": list(parameters)},
            idempotent=False,
        )
        return self._expect_dict(res, "update_integration_instance_parameters")

    # =========================================================================
    # Milestone 5.5: SOAR Scheduled Jobs, Instances & Execution Logs
    # =========================================================================

    def list_jobs(
        self,
        integration: Optional[str] = None,
        enabled: Optional[bool] = None,
        exclude_staging: bool = True,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Lists SOAR scheduled job definitions (auto-paginated)."""
        int_segment = (
            self._encode_segment(integration, "integration", allow_wildcard=True)
            if integration
            else "-"
        )
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/integrations/{int_segment}/jobs"
        params: Dict[str, Any] = {
            "excludeStaging": str(exclude_staging).lower(),
            "pageSize": page_size,
        }
        if enabled is not None:
            params["filter"] = f"enabled = {'true' if bool(enabled) else 'false'}"
        return self._paginate_list_field(
            path, "jobs", "list_jobs", params=params, page_token=page_token, accept_top_level_list=True
        )

    def get_job(
        self,
        integration: str,
        job_id: str,
    ) -> Dict[str, Any]:
        """Retrieves a specific SOAR job definition."""
        clean_int = self._encode_segment(integration, "integration")
        clean_job = self._encode_segment(job_id, "job_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/integrations/{clean_int}/jobs/{clean_job}"
        res = self._request("GET", path)
        return self._expect_dict(res, "get_job")

    def list_job_instances(
        self,
        integration: Optional[str] = None,
        job_id: Optional[str] = None,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Lists runtime job instances across environments (auto-paginated)."""
        int_segment = (
            self._encode_segment(integration, "integration", allow_wildcard=True)
            if integration
            else "-"
        )
        job_segment = (
            self._encode_segment(job_id, "job_id", allow_wildcard=True)
            if job_id
            else "-"
        )
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/integrations/{int_segment}/jobs/{job_segment}/jobInstances"
        params: Dict[str, Any] = {"pageSize": page_size}
        return self._paginate_list_field(
            path,
            "jobInstances",
            "list_job_instances",
            params=params,
            page_token=page_token,
            accept_top_level_list=True,
        )

    def get_job_instance(
        self,
        integration: str,
        job_id: str,
        instance_id: str,
    ) -> Dict[str, Any]:
        """Retrieves a specific runtime job instance."""
        clean_int = self._encode_segment(integration, "integration", allow_wildcard=True)
        clean_job = self._encode_segment(job_id, "job_id", allow_wildcard=True)
        clean_inst = self._encode_segment(instance_id, "instance_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/integrations/{clean_int}/jobs/{clean_job}/jobInstances/{clean_inst}"
        res = self._request("GET", path)
        return self._expect_dict(res, "get_job_instance")

    def get_job_instance_logs(
        self,
        instance_id: str,
        page_size: int = 20,
        order_by: str = "endTime desc",
    ) -> Dict[str, Any]:
        """Retrieves execution logs for a specific job instance."""
        clean_inst = self._encode_segment(instance_id, "instance_id")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/integrations/-/jobs/-/jobInstances/{clean_inst}/logs"
        params: Dict[str, Any] = {
            "pageSize": page_size,
            "orderBy": order_by,
        }
        res = self._request("GET", path, params=params)
        return self._expect_dict(res, "get_job_instance_logs")

    def update_job(
        self,
        integration: str,
        job_id: str,
        job_payload: Dict[str, Any],
        update_mask: str = "script",
    ) -> Dict[str, Any]:
        """Updates a SOAR scheduled job definition via PATCH with updateMask."""
        clean_int = urllib.parse.quote(str(integration).strip().split("/")[-1], safe="")
        clean_job = urllib.parse.quote(str(job_id).strip().split("/")[-1], safe="")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/integrations/{clean_int}/jobs/{clean_job}"
        params: Dict[str, Any] = {"updateMask": update_mask} if update_mask else {}
        res = self._request("PATCH", path, params=params, body=job_payload)
        if isinstance(res, dict):
            return res
        return {}

    def update_job_instance(
        self,
        integration: str,
        job_id: str,
        instance_id: str,
        instance_payload: Dict[str, Any],
        update_mask: str = "script",
    ) -> Dict[str, Any]:
        """Updates a configured runtime SOAR job instance via PATCH with updateMask."""
        clean_int = urllib.parse.quote(str(integration).strip().split("/")[-1], safe="")
        clean_job = urllib.parse.quote(str(job_id).strip().split("/")[-1], safe="")
        clean_inst = urllib.parse.quote(str(instance_id).strip().split("/")[-1], safe="")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/integrations/{clean_int}/jobs/{clean_job}/jobInstances/{clean_inst}"
        params: Dict[str, Any] = {"updateMask": update_mask} if update_mask else {}
        res = self._request("PATCH", path, params=params, body=instance_payload)
        if isinstance(res, dict):
            return res
        return {}

    def create_job_instance(
        self,
        integration: str,
        job_id: str,
        instance_payload: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Creates a new runtime SOAR job instance under a job definition."""
        clean_int = urllib.parse.quote(str(integration).strip().split("/")[-1], safe="")
        clean_job = urllib.parse.quote(str(job_id).strip().split("/")[-1], safe="")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/integrations/{clean_int}/jobs/{clean_job}/jobInstances"
        res = self._request("POST", path, body=instance_payload)
        if isinstance(res, dict):
            return res
        return {}

    # --- Milestone 5.8: Content Hub Marketplace Response Integrations Methods ---

    def list_marketplace_integrations(
        self,
        query_filter: Optional[str] = "powerUp = false",
        order_by: Optional[str] = "identifier asc",
        page_size: int = 1000,
    ) -> Dict[str, Any]:
        """Lists Response Integrations from the Content Hub Marketplace."""
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/marketplaceIntegrations"
        params: Dict[str, Any] = {
            "pageSize": page_size,
        }
        if query_filter:
            params["filter"] = query_filter
        if order_by:
            params["orderBy"] = order_by
        res = self._request("GET", path, params=params)
        return self._expect_dict(res, "list_marketplace_integrations")

    def get_marketplace_integration(self, identifier: str) -> Dict[str, Any]:
        """Retrieves full details for a Marketplace Response Integration."""
        clean_id = self._encode_segment(identifier, "identifier")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/marketplaceIntegrations/{clean_id}"
        res = self._request("GET", path)
        return self._expect_dict(res, "get_marketplace_integration")

    def get_marketplace_integration_diff(self, identifier: str) -> Dict[str, Any]:
        """Retrieves commercial version diff comparing installed vs latest marketplace version."""
        clean_id = self._encode_segment(identifier, "identifier")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/marketplaceIntegrations/{clean_id}:fetchCommercialDiff"
        res = self._request("GET", path)
        return self._expect_dict(res, "get_marketplace_integration_diff")

    def get_integration_affected_items(self, identifier: str) -> Dict[str, Any]:
        """Retrieves downstream environment instances and playbooks affected by an integration."""
        clean_id = urllib.parse.quote(identifier.split("/")[-1], safe="")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/integrations/{clean_id}:fetchAffectedItems"
        res = self._request("GET", path)
        return self._expect_dict(res, "get_integration_affected_items")

    # ------------------------------------------------------------------
    # Context & Response Agent + Integration Instance Readiness
    # ------------------------------------------------------------------

    def list_all_integration_actions(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
        fields: Optional[str] = (
            "actions.name,actions.displayName,actions.integration,"
            "actions.aiCategories,actions.description,actions.custom,nextPageToken"
        ),
    ) -> Dict[str, Any]:
        """Lists all integration actions (including aiCategories) across all installed integrations."""
        path = (
            f"/v1alpha/projects/{self.project_number}/locations/{self.location}"
            f"/instances/{self.customer_id}/integrations/-/actions"
        )
        params: Dict[str, Any] = {"pageSize": int(page_size)}
        if fields:
            params["fields"] = fields
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    # Field mask for ListIntegrationActions. The full payload also carries each action's
    # Python source (``script``) and a long markdown ``aiDescription``; both are opt-in.
    _INTEGRATION_ACTION_FIELDS = (
        "actions.name", "actions.id", "actions.displayName", "actions.description",
        "actions.integration", "actions.enabled", "actions.custom", "actions.actionType",
        "actions.async", "actions.timeoutSeconds", "actions.asyncPollingIntervalSeconds",
        "actions.asyncTotalTimeoutSeconds", "actions.entityTypes", "actions.aiCategories",
        "actions.author", "actions.aiGenerated", "actions.scriptResultName", "nextPageToken",
    )

    def list_integration_actions(
        self,
        integration_id: str = "-",
        filter: Optional[str] = None,
        order_by: Optional[str] = None,
        page_size: int = 1000,
        page_token: Optional[str] = None,
        include_script: bool = False,
        include_ai_description: bool = False,
    ) -> Dict[str, Any]:
        """Lists the actions defined by an installed SOAR integration (one page).

        ``integration_id="-"`` lists actions across all installed integrations.
        Filter syntax is ``Field=value`` (fields: Id, Author, DisplayName, Custom,
        HasJsonResult, Integration, Enabled); ``Field:value`` is rejected by the server.
        """
        integ = self._encode_segment(integration_id, "integration_id", allow_wildcard=True)
        path = (
            f"/v1alpha/projects/{self.project_number}/locations/{self.location}"
            f"/instances/{self.customer_id}/integrations/{integ}/actions"
        )
        fields = list(self._INTEGRATION_ACTION_FIELDS)
        if include_script:
            fields.append("actions.script")
        if include_ai_description:
            fields.append("actions.aiDescription")
        params: Dict[str, Any] = {"pageSize": int(page_size), "fields": ",".join(fields)}
        if filter:
            params["filter"] = filter
        if order_by:
            params["orderBy"] = order_by
        if page_token:
            params["pageToken"] = page_token
        return self._expect_dict(self._request("GET", path, params=params), "list_integration_actions")

    def list_all_integration_instances(
        self,
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Lists all configured and unconfigured integration instances across all integrations."""
        path = (
            f"/v1alpha/projects/{self.project_number}/locations/{self.location}"
            f"/instances/{self.customer_id}/integrations/-/integrationInstances"
        )
        params: Dict[str, Any] = {"pageSize": int(page_size)}
        if page_token:
            params["pageToken"] = page_token
        return self._request("GET", path, params=params)

    def test_integration_instance(self, integration: str, instance_id: str) -> Dict[str, Any]:
        """Executes a live connectivity test ('ping') on a specific integration instance."""
        integ_enc = urllib.parse.quote(str(integration), safe="")
        iid_enc = urllib.parse.quote(str(instance_id), safe="")
        path = (
            f"/v1alpha/projects/{self.project_number}/locations/{self.location}"
            f"/instances/{self.customer_id}/integrations/{integ_enc}"
            f"/integrationInstances/{iid_enc}:executeTest"
        )
        return self._request("POST", path, body={})
