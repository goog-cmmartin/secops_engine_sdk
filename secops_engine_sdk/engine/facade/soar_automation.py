"""Engine mixin: Playbooks, integrations, jobs, marketplace."""

from typing import Any, Dict, List, Optional, Union


from secops_engine_sdk.engine.domain import (
    AlertPlaybookStatus,
    PlaybookInstanceCard,
    PlaybookInstanceRun,
    PlaybookInstanceStep,
    IntegrationActionBatch,
    IntegrationBatch,
    IntegrationDetail,
    IntegrationInstance,
    IntegrationInstanceAffectedItems,
    IntegrationInstanceDeleteResult,
    IntegrationInstanceWriteResult,
    IntegrationSearchQuery,
    JobBatch,
    JobDetail,
    JobExecutionLog,
    JobInstance,
    JobSearchQuery,
    MarketplaceAffectedItems,
    MarketplaceIntegrationInstallResult,
    MarketplaceCommercialDiff,
    MarketplaceIntegrationBatch,
    MarketplaceIntegrationDetail,
    MarketplaceIntegrationSearchQuery,
    PlaybookBatch,
    PlaybookAttachResult,
    PlaybookCategory,
    PlaybookDetail,
    PlaybookSearchQuery,
    PlaybookType,
    RemoteAgent,
    coerce_playbook_type,
)
from secops_engine_sdk.engine.workflows.integration import (
    CreateIntegrationInstanceWorkflow,
    DeleteIntegrationInstanceWorkflow,
    FetchIntegrationInstanceAffectedItemsWorkflow,
    GetIntegrationDetailWorkflow,
    ListIntegrationActionsWorkflow,
    ListIntegrationInstancesWorkflow,
    ListRemoteAgentsWorkflow,
    SearchIntegrationsWorkflow,
    UpdateIntegrationInstanceParametersWorkflow,
)
from secops_engine_sdk.engine.workflows.job import (
    CreateJobInstanceWorkflow,
    GetJobDetailWorkflow,
    GetJobInstanceLogsWorkflow,
    ListJobInstancesWorkflow,
    SearchJobsWorkflow,
    UpdateJobInstanceWorkflow,
    UpdateJobWorkflow,
)
from secops_engine_sdk.engine.workflows.marketplace_integrations import (
    GetMarketplaceIntegrationAffectedItemsWorkflow,
    GetMarketplaceIntegrationDetailWorkflow,
    GetMarketplaceIntegrationDiffWorkflow,
    InstallMarketplaceIntegrationWorkflow,
    SearchMarketplaceIntegrationsWorkflow,
)
from secops_engine_sdk.engine.workflows.playbook import (
    AttachPlaybookToAlertWorkflow,
    DeletePlaybooksWorkflow,
    GetAlertPlaybookInstancesWorkflow,
    GetPlaybookWorkflow,
    ListPlaybookCategoriesWorkflow,
    SavePlaybookWorkflow,
    SearchPlaybooksWorkflow,
    UpdatePlaybookWidgetWorkflow,
)
from secops_engine_sdk.engine.workflows.playbook_health import AuditPlaybookHealthWorkflow
from secops_engine_sdk.engine.workflows.playbook_decay import AuditPlaybookDecayWorkflow
from secops_engine_sdk.engine.facade._base import capability
from secops_engine_sdk.engine.facade._helpers import _normalize_case_id


class SoarAutomationMixin:
    """Playbooks, integrations, jobs, marketplace."""

    _WORKFLOWS = {
        "_search_playbooks_wf": lambda e: SearchPlaybooksWorkflow(e.adapter),
        "_get_playbook_wf": lambda e: GetPlaybookWorkflow(e.adapter),
        "_list_playbook_cats_wf": lambda e: ListPlaybookCategoriesWorkflow(e.adapter),
        "_save_playbook_wf": lambda e: SavePlaybookWorkflow(e.adapter),
        "_update_playbook_widget_wf": lambda e: UpdatePlaybookWidgetWorkflow(e.adapter),
        "_delete_playbooks_wf": lambda e: DeletePlaybooksWorkflow(e.adapter),
        "_attach_playbook_to_alert_wf": lambda e: AttachPlaybookToAlertWorkflow(e.adapter),
        "_alert_playbook_instances_wf": lambda e: GetAlertPlaybookInstancesWorkflow(e.adapter),
        "_audit_soar_playbook_health_wf": lambda e: AuditPlaybookHealthWorkflow(e),
        "_audit_playbook_decay_wf": lambda e: AuditPlaybookDecayWorkflow(e),
        "_search_integrations_wf": lambda e: SearchIntegrationsWorkflow(e.adapter),
        "_get_integration_wf": lambda e: GetIntegrationDetailWorkflow(e.adapter),
        "_list_integration_instances_wf": lambda e: ListIntegrationInstancesWorkflow(e.adapter),
        "_list_integration_actions_wf": lambda e: ListIntegrationActionsWorkflow(e.adapter),
        "_get_integration_instance_affected_items_wf": lambda e: FetchIntegrationInstanceAffectedItemsWorkflow(e.adapter),
        "_delete_integration_instance_wf": lambda e: DeleteIntegrationInstanceWorkflow(
            e.adapter,
            affected_items_workflow=e._get_integration_instance_affected_items_wf,
        ),
        "_create_integration_instance_wf": lambda e: CreateIntegrationInstanceWorkflow(e.adapter),
        "_update_integration_instance_wf": lambda e: UpdateIntegrationInstanceParametersWorkflow(e.adapter),
        "_list_remote_agents_wf": lambda e: ListRemoteAgentsWorkflow(e.adapter),
        "_search_jobs_wf": lambda e: SearchJobsWorkflow(e.adapter),
        "_get_job_wf": lambda e: GetJobDetailWorkflow(e.adapter),
        "_list_job_instances_wf": lambda e: ListJobInstancesWorkflow(e.adapter),
        "_get_job_instance_logs_wf": lambda e: GetJobInstanceLogsWorkflow(e.adapter),
        "_update_job_wf": lambda e: UpdateJobWorkflow(e.adapter),
        "_update_job_instance_wf": lambda e: UpdateJobInstanceWorkflow(e.adapter),
        "_create_job_instance_wf": lambda e: CreateJobInstanceWorkflow(e.adapter),
        "_search_marketplace_integrations_wf": lambda e: SearchMarketplaceIntegrationsWorkflow(e.adapter),
        "_get_marketplace_integration_wf": lambda e: GetMarketplaceIntegrationDetailWorkflow(e.adapter),
        "_get_marketplace_integration_diff_wf": lambda e: GetMarketplaceIntegrationDiffWorkflow(e.adapter),
        "_get_marketplace_affected_items_wf": lambda e: GetMarketplaceIntegrationAffectedItemsWorkflow(e.adapter),
        "_install_marketplace_integration_wf": lambda e: InstallMarketplaceIntegrationWorkflow(e.adapter),
    }

    def get_alert_playbook_status(
        self, case_id: Union[str, int], alert_id: Optional[str] = None
    ) -> List[AlertPlaybookStatus]:
        """Returns the attached playbook + status snapshot for alert(s) in a case.

        Tier-1: reuses the Case Investigation workflow (no extra endpoint) and
        surfaces the playbook association already present in the case-alert payload.
        The reported ``status`` is the alert-level ``playbookStatus`` snapshot, not
        the authoritative per-run instance record.

        Args:
            case_id: Numeric case ID (or resource name; the trailing segment is used).
            alert_id: Optional alert identifier/name to filter to a single alert. When
                omitted, status for every alert in the case is returned.

        Returns:
            A list of :class:`AlertPlaybookStatus`. Empty if the case has no alerts
            (or the given ``alert_id`` does not match).
        """
        cid = _normalize_case_id(case_id)
        investigation = self._investigate_case_wf.execute(case_id=cid)
        target = str(alert_id).strip().split("/")[-1] if alert_id else None

        results: List[AlertPlaybookStatus] = []
        for a in investigation.alerts:
            if target is not None and target not in (a.identifier, a.name, a.alert_id):
                continue
            results.append(
                AlertPlaybookStatus(
                    case_id=cid,
                    alert_id=a.alert_id,
                    alert_display_name=a.display_name,
                    attached_playbook_name=a.attached_playbook_name,
                    status=a.playbook_status,
                    run_count=a.playbook_run_count,
                    alert_group_identifier=a.alert_group_identifier,
                )
            )
        return results

    @capability(
        capability_id="playbook.instances",
        name="Alert Playbook Run Instances",
        description="Retrieves authoritative per-alert playbook run instances and the executed step DAG.",
        category="playbook",
        mcp_tool_name="get_alert_playbook_instances",
        composed=False,
        evidence_path="evidence/playbook/instances",
    )
    def get_alert_playbook_instances(
        self, case_id: Union[str, int], alert_identifier: str
    ) -> List[PlaybookInstanceCard]:
        """Tier-2: lists authoritative playbook *run instances* for an alert.

        Unlike :meth:`get_alert_playbook_status` (a Tier-1 snapshot from the
        case-alert payload), this queries ``legacyGetWorkflowInstancesCards`` for
        the actual run instances attached to the alert.

        Args:
            case_id: Numeric case ID (or resource name; trailing segment is used).
            alert_identifier: Either the opaque ``alertGroupIdentifier`` or a plain
                alert id/name (auto-resolved to the group identifier).

        Returns:
            A list of :class:`PlaybookInstanceCard`. Each card's
            ``definition_identifier`` can be passed to
            :meth:`get_alert_playbook_instance` for the full run.
        """
        cid = _normalize_case_id(case_id)
        return self._alert_playbook_instances_wf.execute(
            case_id=cid, alert_identifier=alert_identifier
        )

    def get_alert_playbook_instance(
        self,
        case_id: Union[str, int],
        alert_identifier: str,
        definition_identifier: Optional[str] = None,
        should_fetch_steps: bool = True,
        collapse_blocks: bool = True,
        loops_requested_iterations: Optional[List[Any]] = None,
    ) -> PlaybookInstanceRun:
        """Tier-2: retrieves one full playbook run instance incl. the step DAG.

        Wraps ``legacyGetWorkflowInstance``. If ``definition_identifier`` is
        omitted, it is resolved from the alert's first instance card.

        Args:
            case_id: Numeric case ID (or resource name; trailing segment is used).
            alert_identifier: Opaque ``alertGroupIdentifier`` or a plain alert
                id/name (auto-resolved).
            definition_identifier: Playbook UUID. Optional; resolved via the cards
                endpoint when not provided.
            should_fetch_steps: Whether to include per-step execution records.
            collapse_blocks: Whether to collapse nested playbook blocks.
            loops_requested_iterations: Optional loop-iteration selectors.

        Returns:
            A :class:`PlaybookInstanceRun` with runtime status, steps, and the
            execution DAG (``relations``).
        """
        cid = _normalize_case_id(case_id)
        return self._alert_playbook_instances_wf.execute_full(
            case_id=cid,
            alert_identifier=alert_identifier,
            definition_identifier=definition_identifier,
            should_fetch_steps=should_fetch_steps,
            collapse_blocks=collapse_blocks,
            loops_requested_iterations=loops_requested_iterations,
        )

    def get_alert_playbook_executed_path(
        self,
        case_id: Union[str, int],
        alert_identifier: str,
        definition_identifier: Optional[str] = None,
    ) -> List[PlaybookInstanceStep]:
        """Return only the playbook steps that actually executed, in run order.

        Convenience wrapper over :meth:`get_alert_playbook_instance` that collapses
        the full conditional step DAG down to the single branch a given run
        actually traversed (see :meth:`PlaybookInstanceRun.executed_path`). Useful
        for post-incident review and for summarizing "what the playbook did" without
        wading through un-taken branches.

        Args:
            case_id: Numeric case ID (or resource name; trailing segment is used).
            alert_identifier: Opaque ``alertGroupIdentifier`` or a plain alert
                id/name (auto-resolved).
            definition_identifier: Playbook UUID. Optional; resolved via the cards
                endpoint when not provided.

        Returns:
            Ordered list of executed :class:`PlaybookInstanceStep` records (may be
            empty if the run has not executed any steps yet).
        """
        run = self.get_alert_playbook_instance(
            case_id=case_id,
            alert_identifier=alert_identifier,
            definition_identifier=definition_identifier,
            should_fetch_steps=True,
        )
        return run.executed_path()

    @capability(
        capability_id="playbook.search",
        name="SOAR Playbook Search & Discovery",
        description="Searches, lists, and filters SOAR playbooks across categories, triggers, and environments.",
        category="playbook",
        mcp_tool_name="search_playbooks",
        composed=False,
        evidence_path="evidence/playbook/search",
    )
    def search_playbooks(
        self,
        query: Optional[Union[str, PlaybookSearchQuery]] = None,
        category: Optional[str] = None,
        is_enabled: Optional[bool] = None,
        playbook_type: Optional[Union[PlaybookType, str]] = None,
        environment: Optional[str] = None,
        limit: int = 100,
    ) -> PlaybookBatch:
        """Executes the SOAR Playbook Search & Filter workflow."""
        if isinstance(query, PlaybookSearchQuery):
            return self._search_playbooks_wf.execute(query)
        pb_type = coerce_playbook_type(playbook_type) if playbook_type is not None else None
        q = PlaybookSearchQuery(
            query=query,
            category=category,
            is_enabled=is_enabled,
            playbook_type=pb_type,
            environment=environment,
            limit=limit,
        )
        return self._search_playbooks_wf.execute(q)

    @capability(
        capability_id="playbook.get",
        name="SOAR Playbook Deep Inspection",
        description="Retrieves complete playbook definition, trigger conditions, and step execution DAG.",
        category="playbook",
        mcp_tool_name="get_playbook",
        composed=False,
        evidence_path="evidence/playbook/get",
    )
    def get_playbook(self, identifier_or_id: str) -> PlaybookDetail:
        """Retrieves full playbook details, triggers, and execution steps."""
        return self._get_playbook_wf.execute(identifier_or_id=identifier_or_id)

    @capability(
        capability_id="playbook.categories",
        name="List Playbook Categories",
        description="Lists all SOAR Playbook folder categories.",
        category="playbook",
        mcp_tool_name="list_playbook_categories",
        composed=False,
        # Explicit: tenant configuration catalog (sized by tenant config, not event volume);
        # agents need the full list, so it is bounded rather than filter-gated.
        cardinality="bounded",
        evidence_path="evidence/playbook/categories",
    )
    def list_playbook_categories(self) -> List[PlaybookCategory]:
        """Lists all SOAR Playbook categories/folders."""
        return self._list_playbook_cats_wf.execute()

    @capability(
        capability_id="playbook.save",
        name="Save SOAR Playbook Definition",
        description="Creates or updates a SOAR playbook or block workflow definition with automatic category ID/name synchronization.",
        category="playbook",
        mcp_tool_name="save_playbook",
        composed=False,
        side_effects=["write_playbook"],
        evidence_path="evidence/playbook/save",
    )
    def save_playbook(
        self,
        playbook_payload: Dict[str, Any],
        category_name: Optional[str] = None,
        is_enabled: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """Creates or updates a SOAR playbook or block workflow definition with automatic category ID/name synchronization."""
        return self._save_playbook_wf.execute(
            playbook_payload=playbook_payload,
            category_name=category_name,
            is_enabled=is_enabled,
        )

    @capability(
        capability_id="playbook.update_widget",
        name="Update SOAR Playbook HTML Widget",
        description="Updates an embedded HTML widget inside a SOAR Playbook's ViewsTemplates and saves the playbook.",
        category="playbook",
        mcp_tool_name="update_playbook_widget",
        composed=True,
        uses=("playbook.get", "playbook.save"),
        side_effects=["write_playbook"],
        evidence_path="evidence/playbook/update_widget",
    )
    def update_playbook_widget(
        self,
        identifier_or_id: str,
        html_content: str,
        step_name_or_id: Optional[str] = None,
        widget_title: Optional[str] = None,
        widget_index: Optional[int] = None,
        update_step_parameter: Optional[str] = None,
        update_step_parameter_value: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Updates an embedded HTML widget inside a SOAR Playbook's ViewsTemplates and saves the playbook."""
        return self._update_playbook_widget_wf.execute(
            identifier_or_id=identifier_or_id,
            html_content=html_content,
            step_name_or_id=step_name_or_id,
            widget_title=widget_title,
            widget_index=widget_index,
            update_step_parameter=update_step_parameter,
            update_step_parameter_value=update_step_parameter_value,
        )

    @capability(
        capability_id="playbook.delete",
        name="Delete SOAR Playbooks",
        description="Deletes one or more SOAR playbooks by UUID identifier, numeric ID, or name.",
        category="playbook",
        mcp_tool_name="delete_playbooks",
        composed=False,
        side_effects=["delete_playbook"],
        evidence_path="evidence/playbook/delete",
    )
    def delete_playbooks(
        self,
        identifiers_or_ids: Union[List[str], str],
    ) -> Dict[str, Any]:
        """Deletes one or more SOAR Playbooks by UUID identifier, numeric ID, or exact name."""
        norm_ids = [identifiers_or_ids] if isinstance(identifiers_or_ids, str) else list(identifiers_or_ids)
        return self._delete_playbooks_wf.execute(identifiers_or_ids=norm_ids)

    def export_playbooks(
        self,
        identifiers: Union[List[str], str],
    ) -> Dict[str, Any]:
        """Exports one or more SOAR playbooks into a portable package payload."""
        norm_ids = [identifiers] if isinstance(identifiers, str) else list(identifiers)
        return self.adapter.export_playbooks(norm_ids)

    @capability(
        capability_id="playbook.attach",
        name="Attach SOAR Playbook to Alert",
        description="Manually attaches and starts a playbook on one alert of a case.",
        category="playbook",
        mcp_tool_name="attach_playbook_to_alert",
        composed=False,
        side_effects=["run_playbook", "write_case_alert"],
        evidence_path="evidence/playbook/attach",
    )
    def attach_playbook_to_alert(
        self,
        case_id: Any,
        alert_group_identifier: str,
        alert_identifier: str,
        playbook_name: str,
        playbook_identifier: Optional[str] = None,
        run_automatic: bool = True,
    ) -> PlaybookAttachResult:
        """Manually attaches and starts a playbook on one alert of a case."""
        return self._attach_playbook_to_alert_wf.execute(
            case_id=case_id,
            alert_group_identifier=alert_group_identifier,
            alert_identifier=alert_identifier,
            playbook_name=playbook_name,
            playbook_identifier=playbook_identifier,
            run_automatic=run_automatic,
        )

    def import_playbooks(
        self,
        blob_base64: str,
        import_as_duplicates: bool = False,
        environments_map: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Imports a base64-encoded SOAR playbook package payload."""
        return self.adapter.import_playbooks(
            blob_base64=blob_base64,
            import_as_duplicates=import_as_duplicates,
            environments_map=environments_map,
        )

    @capability(
        capability_id="playbook.audit_health",
        name="SOAR Playbook Health & Telemetry Audit",
        description="Audits SOAR playbooks and modular blocks for configuration hygiene, failure spikes, faulted actions, and queue latency using native Playbook Dashboard analytics.",
        category="playbook",
        mcp_tool_name="audit_soar_playbook_health",
        composed=True,
        uses=("playbook.search", "dashboard.execute_query"),
        evidence_path="evidence/playbook/audit_health",
    )
    def audit_soar_playbook_health(
        self,
        days: int = 7,
        scan_deep: bool = True,
        fail_threshold_pct: float = 15.0,
        slow_threshold_minutes: float = 3.0,
    ) -> Dict[str, Any]:
        """Audits SOAR playbooks and modular blocks for configuration hygiene, failure spikes, faulted actions, and queue latency."""
        return self._audit_soar_playbook_health_wf.execute(
            days=days,
            scan_deep=scan_deep,
            fail_threshold_pct=fail_threshold_pct,
            slow_threshold_minutes=slow_threshold_minutes,
        )

    @capability(
        capability_id="playbook.decay_audit",
        name="SOAR Playbook Inventory & Decay Audit",
        description="Audits SOAR playbooks and modular nested blocks for 100-pt static resilience, 30-day execution telemetry, Mermaid DAG synthesis, and Firestore persistence.",
        category="playbook",
        mcp_tool_name="audit_playbook_decay",
        composed=True,
        uses=("playbook.search", "playbook.get", "dashboard.execute_query"),
        evidence_path="evidence/playbook/decay_audit",
    )
    def audit_playbook_decay(
        self,
        workflow_identifier: Optional[str] = None,
        category: Optional[str] = None,
        lookback_days: int = 30,
        generate_brief: bool = True,
        persist: bool = True,
        limit: int = 20,
    ) -> Dict[str, Any]:
        """Audits SOAR playbooks and modular nested blocks for 100-pt static resilience, 30-day telemetry, and decay."""
        return self._audit_playbook_decay_wf.execute(
            workflow_identifier=workflow_identifier,
            category=category,
            lookback_days=lookback_days,
            generate_brief=generate_brief,
            persist=persist,
            limit=limit,
        )

    @capability(
        capability_id="integration.search",
        name="SOAR Integration Search & Discovery",
        description="Searches, lists, and filters SOAR integrations across environments, status, and certification.",
        category="integration",
        mcp_tool_name="search_integrations",
        composed=False,
        evidence_path="evidence/integration/search",
    )
    def search_integrations(
        self,
        query: Optional[Union[str, IntegrationSearchQuery]] = None,
        environment: Optional[str] = None,
        is_configured: Optional[bool] = None,
        is_certified: Optional[bool] = None,
        limit: int = 100,
    ) -> IntegrationBatch:
        """Executes the SOAR Integration Search & Filter workflow."""
        if isinstance(query, IntegrationSearchQuery):
            return self._search_integrations_wf.execute(query)
        q = IntegrationSearchQuery(
            query=query,
            environment=environment,
            is_configured=is_configured,
            is_certified=is_certified,
            limit=limit,
        )
        return self._search_integrations_wf.execute(q)

    @capability(
        capability_id="integration.get",
        name="SOAR Integration Deep Inspection",
        description="Retrieves complete integration details, instances, remote agents, and documentation.",
        category="integration",
        mcp_tool_name="get_integration",
        composed=False,
        evidence_path="evidence/integration/get",
    )
    def get_integration(self, identifier: str) -> IntegrationDetail:
        """Retrieves complete details for a specific integration with instances and documentation."""
        return self._get_integration_wf.execute(identifier=identifier)

    @capability(
        capability_id="integration.instances",
        name="List Integration Instances",
        description="Lists configured integration instances across environments or specific integrations.",
        category="integration",
        mcp_tool_name="list_integration_instances",
        composed=False,
        evidence_path="evidence/integration/instances",
    )
    def list_integration_instances(
        self,
        integration_id: Optional[str] = None,
        environment: Optional[str] = None,
    ) -> List[IntegrationInstance]:
        """Lists configured integration instances across environments or for a specific integration."""
        return self._list_integration_instances_wf.execute(
            integration_id=integration_id,
            environment=environment,
        )

    @capability(
        capability_id="integration.actions.list",
        name="List Integration Actions (with configured-instance status)",
        description=(
            "Lists the actions defined by installed SOAR integrations (one integration or all with '-'), "
            "with typed filters (custom, enabled, display name) and, by default, whether each action's "
            "integration has a configured instance and in which environments, so only runnable actions "
            "are chosen. Action scripts are excluded unless requested."
        ),
        category="integration",
        mcp_tool_name="list_integration_actions",
        composed=False,
        # Explicit: tenant configuration catalog (sized by installed integrations, not event
        # volume); agents need the full list, so it is bounded rather than filter-gated.
        cardinality="bounded",
        evidence_path="evidence/integration/actions",
    )
    def list_integration_actions(
        self,
        integration_id: str = "-",
        custom: Optional[bool] = None,
        enabled: Optional[bool] = None,
        display_name: Optional[str] = None,
        filter: Optional[str] = None,
        order_by: Optional[str] = None,
        include_instance_status: bool = True,
        runnable_only: bool = False,
        environment: Optional[str] = None,
        include_script: bool = False,
        include_ai_description: bool = False,
        max_results: int = 1000,
        page_size: int = 1000,
    ) -> IntegrationActionBatch:
        """Lists the actions defined by installed SOAR integrations.

        Listing shows what an integration *can* do, not whether it can run here. With
        ``include_instance_status`` (default True) each action gets
        ``configured_environments``, ``has_configured_instance`` and ``runnable``
        (enabled and a configured instance exists; with ``environment``, one that
        covers that environment or is global). ``runnable_only=True`` drops the rest.

        Args:
            integration_id: integration identifier (e.g. ``"GoogleThreatIntelligence"``),
                or ``"-"`` for all installed integrations.
            custom / enabled / display_name: typed filters (exact match).
            filter: raw server filter AND-ed with the typed ones, ``Field=value`` form
                (fields: Id, Author, DisplayName, Custom, HasJsonResult, Integration,
                Enabled); ``Field:value`` is rejected by the server.
            order_by: e.g. ``"DisplayName asc"`` (DisplayName, Author, Custom).
            include_script / include_ai_description: add the action's Python source /
                long markdown AI description (large; off by default).
            max_results / page_size: bounds on actions returned / per request.
        """
        return self._list_integration_actions_wf.execute(
            integration_id=integration_id,
            custom=custom,
            enabled=enabled,
            display_name=display_name,
            filter=filter,
            order_by=order_by,
            include_instance_status=include_instance_status,
            runnable_only=runnable_only,
            environment=environment,
            include_script=include_script,
            include_ai_description=include_ai_description,
            max_results=max_results,
            page_size=page_size,
        )

    @capability(
        capability_id="integration.instance.affected_items",
        name="SOAR Integration Instance Affected Items",
        description="Resolves affected playbooks and downstream items before instance deletion.",
        category="integration",
        mcp_tool_name="get_integration_instance_affected_items",
        composed=False,
        evidence_path="evidence/integration/instance_affected_items",
    )
    def get_integration_instance_affected_items(
        self,
        integration_id: str,
        instance_id: str,
    ) -> IntegrationInstanceAffectedItems:
        """Retrieves downstream playbooks and items affected by an integration instance."""
        return self._get_integration_instance_affected_items_wf.execute(
            integration_id=integration_id,
            instance_id=instance_id,
        )

    @capability(
        capability_id="integration.instance.delete",
        name="Delete SOAR Integration Instance",
        description="Deletes a configured integration instance with pre-flight dependency guard.",
        category="integration",
        mcp_tool_name="delete_integration_instance",
        composed=True,
        side_effects=["delete_integration_instance"],
        uses=("integration.instance.affected_items",),
        evidence_path="evidence/integration/instance_delete",
    )
    def delete_integration_instance(
        self,
        integration_id: str,
        instance_id: str,
        force: bool = False,
    ) -> IntegrationInstanceDeleteResult:
        """Deletes a configured integration instance with pre-flight dependency guard."""
        return self._delete_integration_instance_wf.execute(
            integration_id=integration_id,
            instance_id=instance_id,
            force=force,
        )

    @capability(
        capability_id="integration.instance.create",
        name="Create SOAR Integration Instance",
        description="Creates an integration instance scoped to one SOAR environment with the integration's default parameter values.",
        category="integration",
        mcp_tool_name="create_integration_instance",
        composed=False,
        side_effects=["write_integration_instance"],
        evidence_path="evidence/integration/instance_create",
    )
    def create_integration_instance(
        self,
        integration_id: str,
        environment: str,
        display_name: str,
        description: Optional[str] = None,
    ) -> IntegrationInstanceWriteResult:
        """Creates an integration instance scoped to one SOAR environment."""
        return self._create_integration_instance_wf.execute(
            integration_id=integration_id,
            environment=environment,
            display_name=display_name,
            description=description,
        )

    @capability(
        capability_id="integration.instance.update",
        name="Update SOAR Integration Instance Parameters",
        description="Sets parameter values on an integration instance by reading its parameter list, merging the requested values, and writing it back.",
        category="integration",
        mcp_tool_name="update_integration_instance",
        # Read-merge-write over two adapter calls. The read (single instance get)
        # has no registered capability of its own, so there is no `uses` edge.
        composed=True,
        side_effects=["write_integration_instance"],
        evidence_path="evidence/integration/instance_update",
    )
    def update_integration_instance(
        self,
        integration_id: str,
        instance_id: str,
        parameter_values: Dict[str, Any],
    ) -> IntegrationInstanceWriteResult:
        """Sets parameter values on an integration instance, keyed by parameter display name."""
        return self._update_integration_instance_wf.execute(
            integration_id=integration_id,
            instance_id=instance_id,
            parameter_values=parameter_values,
        )

    @capability(
        capability_id="integration.remote_agents",
        name="List Remote Execution Agents",
        description="Lists remote proxy execution agents and their supported environments.",
        category="integration",
        mcp_tool_name="list_remote_agents",
        composed=False,
        evidence_path="evidence/integration/remote_agents",
    )
    def list_remote_agents(
        self,
        state_filter: Optional[str] = None,
    ) -> List[RemoteAgent]:
        """Lists remote proxy execution agents."""
        return self._list_remote_agents_wf.execute(state_filter=state_filter)

    @capability(
        capability_id="job.search",
        name="SOAR Scheduled Jobs Discovery",
        description="Searches, lists, and filters SOAR scheduled jobs across integrations and execution schedules.",
        category="job",
        mcp_tool_name="search_jobs",
        composed=False,
        evidence_path="evidence/job/search",
    )
    def search_jobs(
        self,
        query: Optional[Union[str, JobSearchQuery]] = None,
        integration: Optional[str] = None,
        enabled: Optional[bool] = None,
        limit: int = 100,
    ) -> JobBatch:
        """Executes the SOAR Scheduled Jobs Search & Filter workflow."""
        if isinstance(query, JobSearchQuery):
            return self._search_jobs_wf.execute(query)
        q = JobSearchQuery(
            query=query,
            integration=integration,
            enabled=enabled,
            limit=limit,
        )
        return self._search_jobs_wf.execute(q)

    @capability(
        capability_id="job.get",
        name="SOAR Scheduled Job Deep Inspection",
        description="Retrieves complete job details, deployed runtime instances, and recent execution logs.",
        category="job",
        mcp_tool_name="get_job",
        composed=False,
        evidence_path="evidence/job/get",
    )
    def get_job(
        self,
        integration: str,
        job_id: str,
    ) -> JobDetail:
        """Retrieves complete details for a specific SOAR job with instances and logs."""
        return self._get_job_wf.execute(
            integration=integration,
            job_id=job_id,
        )

    @capability(
        capability_id="job.instances",
        name="List Job Instances",
        description="Lists runtime job instances deployed across environments or specific jobs.",
        category="job",
        mcp_tool_name="list_job_instances",
        composed=False,
        evidence_path="evidence/job/instances",
    )
    def list_job_instances(
        self,
        integration: Optional[str] = None,
        job_id: Optional[str] = None,
    ) -> List[JobInstance]:
        """Lists runtime job instances across environments or for a specific job."""
        return self._list_job_instances_wf.execute(
            integration=integration,
            job_id=job_id,
        )

    @capability(
        capability_id="job.logs",
        name="Get Job Instance Execution Logs",
        description="Retrieves execution run records and output logs for a job instance.",
        category="job",
        mcp_tool_name="get_job_instance_logs",
        composed=False,
        evidence_path="evidence/job/logs",
    )
    def get_job_instance_logs(
        self,
        job_instance_id: str,
        limit: int = 20,
        order_by: str = "endTime desc",
    ) -> List[JobExecutionLog]:
        """Retrieves execution run records and text logs for a specific job instance."""
        return self._get_job_instance_logs_wf.execute(
            job_instance_id=job_instance_id,
            limit=limit,
            order_by=order_by,
        )

    @capability(
        capability_id="job.update",
        name="Update SOAR Scheduled Job",
        description="Updates a SOAR scheduled job definition (script, description, enabled, parameters) and optionally syncs script changes to its active job instances.",
        category="job",
        mcp_tool_name="update_job",
        composed=False,
        side_effects=["write_job"],
        evidence_path="evidence/job/update",
    )
    def update_job(
        self,
        integration: str,
        job_id: str,
        script: Optional[str] = None,
        description: Optional[str] = None,
        enabled: Optional[bool] = None,
        parameters: Optional[List[Dict[str, Any]]] = None,
        update_mask: Optional[str] = None,
        sync_instances: bool = True,
    ) -> Dict[str, Any]:
        """Updates a SOAR scheduled job definition and optionally syncs script changes to its active job instances."""
        return self._update_job_wf.execute(
            integration=integration,
            job_id=job_id,
            script=script,
            description=description,
            enabled=enabled,
            parameters=parameters,
            update_mask=update_mask,
            sync_instances=sync_instances,
        )

    @capability(
        capability_id="job.instance.update",
        name="Update SOAR Job Instance",
        description="Updates a configured runtime SOAR job instance (script, schedule, parameters, or enabled status).",
        category="job",
        mcp_tool_name="update_job_instance",
        composed=False,
        side_effects=["write_job_instance"],
        evidence_path="evidence/job/instance_update",
    )
    def update_job_instance(
        self,
        integration: str,
        job_id: str,
        instance_id: str,
        script: Optional[str] = None,
        enabled: Optional[bool] = None,
        interval_seconds: Optional[int] = None,
        parameters: Optional[List[Dict[str, Any]]] = None,
        advanced_config: Optional[Dict[str, Any]] = None,
        update_mask: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Updates a configured runtime SOAR job instance (script, schedule, parameters, or enabled status)."""
        return self._update_job_instance_wf.execute(
            integration=integration,
            job_id=job_id,
            instance_id=instance_id,
            script=script,
            enabled=enabled,
            interval_seconds=interval_seconds,
            parameters=parameters,
            advanced_config=advanced_config,
            update_mask=update_mask,
        )

    @capability(
        capability_id="job.instance.create",
        name="Create SOAR Job Instance",
        description="Creates a new scheduled runtime SOAR job instance under a job definition.",
        category="job",
        mcp_tool_name="create_job_instance",
        composed=False,
        side_effects=["create_job_instance"],
        evidence_path="evidence/job/instance_create",
    )
    def create_job_instance(
        self,
        integration: str,
        job_id: str,
        instance_payload: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Creates a new scheduled runtime SOAR job instance under a job definition."""
        return self._create_job_instance_wf.execute(
            integration=integration,
            job_id=job_id,
            instance_payload=instance_payload,
        )

    # --- Milestone 5.8: Content Hub Marketplace Response Integrations Methods ---

    @capability(
        capability_id="marketplace_integration.search",
        name="Search Marketplace Response Integrations",
        description="Discovers, searches, and filters Marketplace Response Integrations across categories and update states.",
        category="marketplace_integration",
        mcp_tool_name="search_marketplace_integrations",
        composed=False,
        evidence_path="evidence/marketplace_integration/search",
    )
    def search_marketplace_integrations(
        self,
        query: Optional[str] = None,
        category: Optional[str] = None,
        installed: Optional[bool] = None,
        update_available: Optional[bool] = None,
        certified: Optional[bool] = None,
        limit: int = 50,
    ) -> MarketplaceIntegrationBatch:
        """Discovers, searches, and filters Marketplace Response Integrations."""
        q = MarketplaceIntegrationSearchQuery(
            query=query,
            category=category,
            installed=installed,
            update_available=update_available,
            certified=certified,
            limit=limit,
        )
        return self._search_marketplace_integrations_wf.execute(q)

    @capability(
        capability_id="marketplace_integration.get",
        name="Marketplace Response Integration Deep Inspection",
        description="Retrieves complete integration composite, actions, connectors, jobs, managers, and release notes.",
        category="marketplace_integration",
        mcp_tool_name="get_marketplace_integration",
        composed=False,
        evidence_path="evidence/marketplace_integration/get",
    )
    def get_marketplace_integration(
        self,
        identifier_or_title: str,
    ) -> MarketplaceIntegrationDetail:
        """Retrieves full details for a Marketplace Response Integration."""
        return self._get_marketplace_integration_wf.execute(identifier_or_title)

    @capability(
        capability_id="marketplace_integration.diff",
        name="Marketplace Commercial Version Diff",
        description="Compares commercial upgrade differences and overrides between installed and target versions.",
        category="marketplace_integration",
        mcp_tool_name="get_marketplace_integration_diff",
        composed=False,
        evidence_path="evidence/marketplace_integration/diff",
    )
    def get_marketplace_integration_diff(
        self,
        identifier_or_title: str,
    ) -> MarketplaceCommercialDiff:
        """Retrieves commercial version diff comparing installed vs latest marketplace version."""
        return self._get_marketplace_integration_diff_wf.execute(identifier_or_title)

    @capability(
        capability_id="marketplace_integration.affected_items",
        name="Marketplace Downstream Affected Items",
        description="Resolves affected environment instances and active playbooks before integration modifications.",
        category="marketplace_integration",
        mcp_tool_name="get_marketplace_integration_affected_items",
        composed=False,
        evidence_path="evidence/marketplace_integration/affected_items",
    )
    def get_marketplace_integration_affected_items(
        self,
        identifier_or_title: str,
    ) -> MarketplaceAffectedItems:
        """Retrieves downstream environment instances and playbooks affected by an integration."""
        return self._get_marketplace_affected_items_wf.execute(identifier_or_title)

    @capability(
        capability_id="marketplace_integration.install",
        name="Install Marketplace Response Integration",
        description="Installs a Marketplace Response Integration into the tenant without creating instances or storing credentials.",
        category="marketplace_integration",
        mcp_tool_name="install_marketplace_integration",
        composed=False,
        side_effects=["install_marketplace_integration"],
        evidence_path="evidence/marketplace_integration/install",
    )
    def install_marketplace_integration(
        self,
        identifier: str,
        version: Optional[str] = None,
        staging: bool = False,
        override_mapping: bool = False,
    ) -> MarketplaceIntegrationInstallResult:
        """Installs a Marketplace Response Integration into the tenant."""
        return self._install_marketplace_integration_wf.execute(
            identifier=identifier,
            version=version,
            staging=staging,
            override_mapping=override_mapping,
        )
