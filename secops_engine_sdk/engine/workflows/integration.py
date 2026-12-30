import json
from typing import Any, Dict, List, Optional

from secops_engine_sdk.engine.domain import (
    IntegrationAction,
    IntegrationActionBatch,
    IntegrationBatch,
    IntegrationDetail,
    IntegrationInstance,
    IntegrationInstanceAffectedItems,
    IntegrationInstanceDeleteResult,
    IntegrationInstanceParameter,
    IntegrationInstanceWriteResult,
    IntegrationSearchQuery,
    IntegrationSummary,
    IntegrationType,
    RemoteAgent,
)



def _parse_integration_type(raw_type: str) -> IntegrationType:
    try:
        return IntegrationType(raw_type.upper())
    except Exception:
        return IntegrationType.UNKNOWN


def _parse_environments_list(raw_envs: Any) -> List[str]:
    if isinstance(raw_envs, list):
        return [str(e) for e in raw_envs]
    if isinstance(raw_envs, str):
        raw_envs = raw_envs.strip()
        if raw_envs.startswith("[") and raw_envs.endswith("]"):
            try:
                parsed = json.loads(raw_envs)
                if isinstance(parsed, list):
                    return [str(e) for e in parsed]
            except Exception:
                pass
        if raw_envs:
            return [raw_envs]
    return []


def _extract_integration_id_from_instance(inst: Dict[str, Any], default: str = "") -> str:
    """Extracts parent integration identifier from an integration instance dict."""
    explicit_id = inst.get("integrationIdentifier")
    if explicit_id:
        return str(explicit_id)
    name = str(inst.get("name", ""))
    parts = [p for p in name.split("/") if p]
    if "integrations" in parts:
        idx = parts.index("integrations")
        if idx + 1 < len(parts):
            return parts[idx + 1]
    return default


class SearchIntegrationsWorkflow:
    """Executes search and multi-facet filtering across SOAR integrations."""

    def __init__(self, adapter: Any):
        self.adapter = adapter

    def execute(self, query: Optional[IntegrationSearchQuery] = None) -> IntegrationBatch:
        q = query or IntegrationSearchQuery()

        # 1. Fetch live base integrations
        raw_integrations = self.adapter.list_integrations(page_size=1000)

        # 2. Fetch live instances to build instance count and environment index
        raw_instances = self.adapter.list_integration_instances(page_size=1000)

        instance_count_by_integration: Dict[str, int] = {}
        configured_by_integration: Dict[str, bool] = {}
        envs_by_integration: Dict[str, set] = {}

        for inst in raw_instances:
            int_id = _extract_integration_id_from_instance(inst)
            if not int_id:
                continue
            instance_count_by_integration[int_id] = instance_count_by_integration.get(int_id, 0) + 1
            if inst.get("configured", False):
                configured_by_integration[int_id] = True
            env = inst.get("environment", "*")
            if int_id not in envs_by_integration:
                envs_by_integration[int_id] = set()
            envs_by_integration[int_id].add(env)

        # 3. Map into IntegrationSummary and filter
        filtered_summaries: List[IntegrationSummary] = []

        for raw_int in raw_integrations:
            ident = raw_int.get("identifier") or raw_int.get("name", "").split("/")[-1]
            display_name = raw_int.get("displayName") or ident
            desc = raw_int.get("description", "")
            version = str(raw_int.get("version") or raw_int.get("latestVersion") or "")
            custom = bool(raw_int.get("custom", False))
            certified = bool(raw_int.get("certified", False))
            staging = bool(raw_int.get("staging", False))
            py_ver = raw_int.get("pythonVersion", "V3_11")
            int_type = _parse_integration_type(raw_int.get("type", "RESPONSE"))
            inst_count = instance_count_by_integration.get(ident, 0)
            is_conf = configured_by_integration.get(ident, False)
            int_envs = envs_by_integration.get(ident, set())

            # Keyword filter
            if q.query:
                term = q.query.lower().strip()
                if term not in ident.lower() and term not in display_name.lower() and term not in desc.lower():
                    continue

            # Certified filter
            if q.is_certified is not None:
                if certified != q.is_certified:
                    continue

            # Configured filter
            if q.is_configured is not None:
                if is_conf != q.is_configured:
                    continue

            # Environment filter
            if q.environment:
                # Matches if specific env is present, or if global '*' is present
                if q.environment not in int_envs and "*" not in int_envs:
                    continue

            summary = IntegrationSummary(
                identifier=ident,
                display_name=display_name,
                description=desc,
                version=version,
                custom=custom,
                certified=certified,
                staging=staging,
                python_version=py_ver,
                integration_type=int_type,
                instances_count=inst_count,
                raw=raw_int,
            )
            filtered_summaries.append(summary)

        # Sort: Configured / high-instance integrations first, then alphabetical
        filtered_summaries.sort(key=lambda s: (-s.instances_count, s.display_name.lower()))

        total_count = len(filtered_summaries)
        limited_results = filtered_summaries[: q.limit]

        return IntegrationBatch(
            results=limited_results,
            total_count=total_count,
        )


class GetIntegrationDetailWorkflow:
    """Retrieves full details for a specific integration with instances and documentation."""

    def __init__(self, adapter: Any):
        self.adapter = adapter

    def execute(self, identifier: str) -> IntegrationDetail:
        ident_clean = identifier.strip()
        if not ident_clean:
            raise ValueError("Integration identifier must not be empty.")

        # 1. Fetch base integration
        raw_integrations = self.adapter.list_integrations(page_size=1000)
        raw_int = next(
            (
                i
                for i in raw_integrations
                if (i.get("identifier") or i.get("name", "").split("/")[-1]).lower() == ident_clean.lower()
                or str(i.get("displayName", "")).lower() == ident_clean.lower()
            ),
            None,
        )
        found_in_catalog = raw_int is not None
        if not raw_int:
            raw_int = {
                "identifier": ident_clean,
                "displayName": ident_clean,
                "description": "",
                "version": "",
                "custom": False,
                "certified": False,
                "staging": False,
                "pythonVersion": "V3_11",
                "type": "RESPONSE",
            }

        canonical_ident = raw_int.get("identifier") or ident_clean
        display_name = raw_int.get("displayName") or canonical_ident
        desc = raw_int.get("description", "")
        version = str(raw_int.get("version") or raw_int.get("latestVersion") or "")
        custom = bool(raw_int.get("custom", False))
        certified = bool(raw_int.get("certified", False))
        staging = bool(raw_int.get("staging", False))
        py_ver = raw_int.get("pythonVersion", "V3_11")
        int_type = _parse_integration_type(raw_int.get("type", "RESPONSE"))

        # 2. Fetch instances for this integration
        raw_instances = self.adapter.list_integration_instances(integration_id=canonical_ident)
        instances: List[IntegrationInstance] = []
        for inst in raw_instances:
            inst_ident = inst.get("identifier") or inst.get("name", "").split("/")[-1]
            instances.append(
                IntegrationInstance(
                    identifier=inst_ident,
                    integration_identifier=canonical_ident,
                    display_name=inst.get("displayName") or inst_ident,
                    environment=inst.get("environment", "*"),
                    is_configured=bool(inst.get("configured", False)),
                    is_remote=bool(inst.get("remote", False)),
                    is_system_default=bool(inst.get("systemDefault", False)),
                    name=inst.get("name", ""),
                    raw=inst,
                )
            )

        # 3. Fetch marketplace documentation and categories
        doc_uri = None
        categories: List[str] = []
        mp_data = None
        try:
            mp_data = self.adapter.get_marketplace_integration(canonical_ident)
            if mp_data:
                doc_uri = mp_data.get("documentationUri")
                categories = mp_data.get("categories", [])
                if not desc and mp_data.get("description"):
                    desc = mp_data.get("description")
                if not version and mp_data.get("version"):
                    version = mp_data.get("version")
        except Exception:
            pass

        if not found_in_catalog and not instances and not (mp_data and mp_data.get("name")):
            raise ValueError(f"Integration '{identifier}' not found in live SOAR catalog.")

        # 4. Correlate remote agents supporting the environments of these instances
        remote_agents: List[RemoteAgent] = []
        raw_res = self.adapter.list_remote_agents()
        raw_agents = raw_res.get("remoteAgents", []) if isinstance(raw_res, dict) else raw_res
        inst_envs = set(inst.environment for inst in instances)
        for a in raw_agents:
            if not isinstance(a, dict):
                continue
            agent_id = a.get("name", "").split("/")[-1]
            agent_ident = a.get("identifier") or agent_id
            agent_envs = _parse_environments_list(a.get("environments"))
            # If agent supports any environment of this integration's instances
            if "*" in inst_envs or any(env in inst_envs for env in agent_envs):
                remote_agents.append(
                    RemoteAgent(
                        id=agent_id,
                        identifier=agent_ident,
                        display_name=a.get("displayName") or agent_ident,
                        agent_state=a.get("agentState", "ACTIVE"),
                        environments=agent_envs,
                        logging_level=a.get("loggingLevel", "ERROR"),
                        installer_link=a.get("installerLink"),
                        raw=a,
                    )
                )

        return IntegrationDetail(
            identifier=canonical_ident,
            display_name=display_name,
            description=desc,
            version=version,
            custom=custom,
            certified=certified,
            staging=staging,
            python_version=py_ver,
            integration_type=int_type,
            documentation_uri=doc_uri,
            categories=categories,
            instances=instances,
            remote_agents=remote_agents,
            raw=raw_int,
        )


class ListIntegrationInstancesWorkflow:
    """Lists configured integration instances with optional integration/environment filtering."""

    def __init__(self, adapter: Any):
        self.adapter = adapter

    def execute(
        self,
        integration_id: Optional[str] = None,
        environment: Optional[str] = None,
    ) -> List[IntegrationInstance]:
        raw_instances = self.adapter.list_integration_instances(
            integration_id=integration_id,
            environment=environment,
        )
        instances: List[IntegrationInstance] = []
        for inst in raw_instances:
            inst_ident = inst.get("identifier") or inst.get("name", "").split("/")[-1]
            int_id = _extract_integration_id_from_instance(inst, default=integration_id or "")
            instances.append(
                IntegrationInstance(
                    identifier=inst_ident,
                    integration_identifier=int_id,
                    display_name=inst.get("displayName") or inst_ident,
                    environment=inst.get("environment", "*"),
                    is_configured=bool(inst.get("configured", False)),
                    is_remote=bool(inst.get("remote", False)),
                    is_system_default=bool(inst.get("systemDefault", False)),
                    name=inst.get("name", ""),
                    raw=inst,
                )
            )
        return instances


def _to_opt_int(value: Any) -> Optional[int]:
    try:
        return int(value) if value is not None and str(value).strip() != "" else None
    except (TypeError, ValueError):
        return None


def _parse_integration_action(raw: Dict[str, Any]) -> IntegrationAction:
    name = raw.get("name", "")
    integration = raw.get("integration") or (name.split("/integrations/")[1].split("/")[0] if "/integrations/" in name else "")
    return IntegrationAction(
        name=name,
        action_id=str(raw.get("id") or name.split("/")[-1]),
        integration=integration,
        display_name=raw.get("displayName") or "",
        description=raw.get("description") or "",
        enabled=bool(raw.get("enabled", True)),
        custom=bool(raw.get("custom", False)),
        action_type=raw.get("actionType") or "",
        is_async=bool(raw.get("async", False)),
        timeout_seconds=_to_opt_int(raw.get("timeoutSeconds")),
        async_polling_interval_seconds=_to_opt_int(raw.get("asyncPollingIntervalSeconds")),
        async_total_timeout_seconds=_to_opt_int(raw.get("asyncTotalTimeoutSeconds")),
        entity_types=list(raw.get("entityTypes") or []),
        ai_categories=list(raw.get("aiCategories") or []),
        author=raw.get("author") or "",
        ai_generated=bool(raw.get("aiGenerated", False)),
        script_result_name=raw.get("scriptResultName") or "",
        script=raw.get("script"),
        ai_description=raw.get("aiDescription"),
        raw=raw,
    )


def build_integration_action_filter(
    custom: Optional[bool] = None,
    enabled: Optional[bool] = None,
    display_name: Optional[str] = None,
    raw_filter: Optional[str] = None,
) -> Optional[str]:
    """AIP-style filter for ListIntegrationActions using the ``Field=value`` form the
    server accepts (``Field:value`` fails server-side)."""
    clauses: List[str] = []
    if custom is not None:
        clauses.append(f"Custom={'true' if custom else 'false'}")
    if enabled is not None:
        clauses.append(f"Enabled={'true' if enabled else 'false'}")
    if display_name:
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in display_name):
            raise ValueError("Invalid control character in display_name.")
        esc = display_name.replace("\\", "\\\\").replace('"', '\\"')
        clauses.append(f'DisplayName="{esc}"')
    if raw_filter and raw_filter.strip():
        clauses.append(f"({raw_filter.strip()})" if clauses else raw_filter.strip())
    return " AND ".join(clauses) if clauses else None


class ListIntegrationActionsWorkflow:
    """Lists integration actions, annotated by default with configured-instance status."""

    MAX_PAGES = 50

    def __init__(self, adapter: Any, instances_workflow: Optional["ListIntegrationInstancesWorkflow"] = None):
        self.adapter = adapter
        self.instances_workflow = instances_workflow or ListIntegrationInstancesWorkflow(adapter)

    def execute(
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
        if not isinstance(max_results, int) or isinstance(max_results, bool) or max_results < 1:
            raise ValueError(f"max_results must be a positive integer, got {max_results!r}")
        if not isinstance(page_size, int) or isinstance(page_size, bool) or not 1 <= page_size <= 1000:
            raise ValueError(f"page_size must be an integer in [1, 1000], got {page_size!r}")
        if (runnable_only or environment) and not include_instance_status:
            raise ValueError("runnable_only and environment need include_instance_status=True.")

        filter_str = build_integration_action_filter(custom, enabled, display_name, filter)

        configured: Optional[Dict[str, List[str]]] = None
        if include_instance_status:
            # One call for every instance; errors propagate (no silent "unknown" status).
            configured = {}
            target = None if integration_id in (None, "", "-") else integration_id
            for inst in self.instances_workflow.execute(integration_id=target):
                if inst.is_configured:
                    envs = configured.setdefault(inst.integration_identifier, [])
                    if inst.environment not in envs:
                        envs.append(inst.environment)

        actions: List[IntegrationAction] = []
        token: Optional[str] = None
        pages = 0
        fetched = 0
        truncated = False
        while len(actions) < max_results and pages < self.MAX_PAGES:
            res = self.adapter.list_integration_actions(
                integration_id=integration_id or "-",
                filter=filter_str,
                order_by=order_by,
                page_size=page_size,
                page_token=token,
                include_script=include_script,
                include_ai_description=include_ai_description,
            )
            pages += 1
            raw_items = res.get("actions", [])
            if not isinstance(raw_items, list):
                raise ValueError(f"Unexpected 'actions' type in response: {type(raw_items).__name__}")
            for raw in raw_items:
                if len(actions) >= max_results:
                    truncated = True
                    break
                fetched += 1
                action = _parse_integration_action(raw)
                if configured is not None:
                    envs = sorted(configured.get(action.integration, []))
                    action.configured_environments = envs
                    action.has_configured_instance = bool(envs)
                    action.runnable = (
                        action.runnable_in(environment) if environment else bool(action.enabled and envs)
                    )
                if runnable_only and not action.runnable:
                    continue
                actions.append(action)
            token = res.get("nextPageToken") or None
            if truncated or not token:
                break
        if token and not truncated:
            # Stopped on max_results or MAX_PAGES with pages still unread.
            truncated = True

        return IntegrationActionBatch(
            actions=actions,
            integration_id=integration_id or "-",
            instance_status_included=include_instance_status,
            environment=environment,
            truncated=truncated,
            provenance={
                "endpoint": "integrations/{integration_id}/actions",
                "filter": filter_str,
                "order_by": order_by,
                "pages": pages,
                "actions_fetched": fetched,
                "runnable_only": runnable_only,
                "integrations_with_configured_instances": (
                    len(configured) if configured is not None else None
                ),
            },
        )


class ListRemoteAgentsWorkflow:
    """Lists remote proxy execution agents."""

    def __init__(self, adapter: Any):
        self.adapter = adapter

    def execute(self, state_filter: Optional[str] = None) -> List[RemoteAgent]:
        raw_res = self.adapter.list_remote_agents(state_filter=state_filter)
        raw_agents = raw_res.get("remoteAgents", []) if isinstance(raw_res, dict) else raw_res
        agents: List[RemoteAgent] = []
        for a in raw_agents:
            agent_id = a.get("name", "").split("/")[-1]
            agent_ident = a.get("identifier") or agent_id
            agent_envs = _parse_environments_list(a.get("environments"))
            agents.append(
                RemoteAgent(
                    id=agent_id,
                    identifier=agent_ident,
                    display_name=a.get("displayName") or agent_ident,
                    agent_state=a.get("agentState", "ACTIVE"),
                    environments=agent_envs,
                    logging_level=a.get("loggingLevel", "ERROR"),
                    installer_link=a.get("installerLink"),
                    raw=a,
                )
            )
        return agents


class FetchIntegrationInstanceAffectedItemsWorkflow:
    """Retrieves downstream playbooks and items affected by an integration instance."""

    def __init__(self, adapter: Any):
        self.adapter = adapter

    def execute(self, integration_id: str, instance_id: str) -> IntegrationInstanceAffectedItems:
        clean_int = integration_id.strip().split("/")[-1]
        clean_inst = instance_id.strip().split("/")[-1]
        if not clean_int or not clean_inst:
            raise ValueError("Both integration_id and instance_id must be provided.")

        raw = self.adapter.get_integration_instance_affected_items(clean_int, clean_inst)
        raw_playbooks = raw.get("playbooks") or raw.get("affectedPlaybooks") or []
        playbook_names: List[str] = []
        for pb in raw_playbooks:
            if isinstance(pb, dict):
                name = pb.get("displayName") or pb.get("name") or pb.get("identifier") or ""
                if name:
                    playbook_names.append(name)
            elif isinstance(pb, str):
                playbook_names.append(pb)

        return IntegrationInstanceAffectedItems(
            integration_identifier=clean_int,
            instance_identifier=clean_inst,
            affected_playbooks=playbook_names,
            raw=raw,
        )


class DeleteIntegrationInstanceWorkflow:
    """Orchestrates deletion of an integration instance with pre-flight dependency guard."""

    def __init__(self, adapter: Any, affected_items_workflow: Optional[FetchIntegrationInstanceAffectedItemsWorkflow] = None):
        self.adapter = adapter
        self.affected_items_workflow = affected_items_workflow or FetchIntegrationInstanceAffectedItemsWorkflow(adapter)

    def execute(
        self,
        integration_id: str,
        instance_id: str,
        force: bool = False,
    ) -> IntegrationInstanceDeleteResult:
        clean_int = integration_id.strip().split("/")[-1]
        clean_inst = instance_id.strip().split("/")[-1]
        if not clean_int or not clean_inst:
            raise ValueError("Both integration_id and instance_id must be provided.")

        # Pre-flight check
        affected = self.affected_items_workflow.execute(clean_int, clean_inst)
        if affected.has_affected_items and not force:
            pb_list = ", ".join(f"'{p}'" for p in affected.affected_playbooks)
            raise ValueError(
                f"Cannot delete instance '{clean_inst}' for integration '{clean_int}': "
                f"{len(affected.affected_playbooks)} playbook(s) depend on it ({pb_list}). "
                f"Pass force=True to delete anyway."
            )

        self.adapter.delete_integration_instance(clean_int, clean_inst)

        return IntegrationInstanceDeleteResult(
            integration_identifier=clean_int,
            instance_identifier=clean_inst,
            success=True,
            message=f"Successfully deleted instance '{clean_inst}' of integration '{clean_int}'.",
            affected_playbooks_count=len(affected.affected_playbooks),
        )


def _map_written_instance(
    raw: Dict[str, Any],
    integration_id: str,
    updated_parameters: Optional[List[str]] = None,
) -> IntegrationInstanceWriteResult:
    """Maps an instance write response. Parameter values are dropped so secrets never leave the adapter response."""
    inst_ident = raw.get("identifier") or str(raw.get("name", "")).split("/")[-1]
    if not inst_ident:
        raise RuntimeError("Integration instance response carried no identifier.")
    parameters = [
        IntegrationInstanceParameter(
            display_name=str(p.get("displayName") or p.get("propertyName") or ""),
            property_name=str(p.get("propertyName") or p.get("displayName") or ""),
            type=str(p.get("type") or ""),
            is_mandatory=bool(p.get("mandatory", False)),
            has_value=p.get("value") not in (None, ""),
        )
        for p in (raw.get("parameters") or [])
        if isinstance(p, dict)
    ]
    instance = IntegrationInstance(
        identifier=inst_ident,
        integration_identifier=_extract_integration_id_from_instance(raw, default=integration_id),
        display_name=raw.get("displayName") or inst_ident,
        environment=raw.get("environment", "*"),
        is_configured=bool(raw.get("configured", False)),
        is_remote=bool(raw.get("remote", False)),
        is_system_default=bool(raw.get("systemDefault", False)),
        name=raw.get("name", ""),
        raw={k: v for k, v in raw.items() if k != "parameters"},
    )
    return IntegrationInstanceWriteResult(
        instance=instance,
        parameters=parameters,
        updated_parameters=list(updated_parameters or []),
    )


class CreateIntegrationInstanceWorkflow:
    """Creates an integration instance scoped to one SOAR environment.

    The instance is created with the integration's default parameter values.
    Mandatory parameters without a default stay unset and are reported on the
    result; set them with ``UpdateIntegrationInstanceParametersWorkflow``.
    """

    def __init__(self, adapter: Any):
        self.adapter = adapter

    def execute(
        self,
        integration_id: str,
        environment: str,
        display_name: str,
        description: Optional[str] = None,
    ) -> IntegrationInstanceWriteResult:
        clean_int = (integration_id or "").strip().split("/")[-1]
        clean_env = (environment or "").strip()
        clean_name = (display_name or "").strip()
        if not clean_int:
            raise ValueError("integration_id must be provided.")
        if not clean_env:
            raise ValueError("environment must be provided (use '*' for all environments).")
        if not clean_name:
            raise ValueError("display_name must be provided.")

        raw = self.adapter.create_integration_instance(
            clean_int,
            clean_env,
            clean_name,
            description=description,
        )
        return _map_written_instance(raw, clean_int)


class UpdateIntegrationInstanceParametersWorkflow:
    """Sets parameter values on an integration instance (read, merge, write).

    Reads the instance's current parameter list, sets the requested values by
    parameter display name or property name, and writes the full list back.
    An unknown parameter name fails before any write.
    """

    def __init__(self, adapter: Any):
        self.adapter = adapter

    def execute(
        self,
        integration_id: str,
        instance_id: str,
        parameter_values: Dict[str, Any],
    ) -> IntegrationInstanceWriteResult:
        clean_int = (integration_id or "").strip().split("/")[-1]
        clean_inst = (instance_id or "").strip().split("/")[-1]
        if not clean_int or not clean_inst:
            raise ValueError("Both integration_id and instance_id must be provided.")
        if not isinstance(parameter_values, dict) or not parameter_values:
            raise ValueError("parameter_values must be a non-empty mapping of parameter name to value.")

        current = self.adapter.get_integration_instance(clean_int, clean_inst)
        parameters = [dict(p) for p in (current.get("parameters") or []) if isinstance(p, dict)]
        by_name: Dict[str, Dict[str, Any]] = {}
        for p in parameters:
            for key in (p.get("displayName"), p.get("propertyName")):
                if key:
                    by_name[str(key).strip().lower()] = p

        unknown = [name for name in parameter_values if str(name).strip().lower() not in by_name]
        if unknown:
            known = sorted({str(p.get("displayName") or p.get("propertyName")) for p in parameters})
            raise ValueError(
                f"Unknown parameter(s) for instance '{clean_inst}' of integration '{clean_int}': "
                f"{', '.join(sorted(str(u) for u in unknown))}. Known parameters: {', '.join(known)}."
            )

        updated: List[str] = []
        for name, value in parameter_values.items():
            target = by_name[str(name).strip().lower()]
            if isinstance(value, bool):
                target["value"] = "true" if value else "false"
            else:
                target["value"] = "" if value is None else str(value)
            updated.append(str(target.get("displayName") or target.get("propertyName")))

        raw = self.adapter.update_integration_instance_parameters(clean_int, clean_inst, parameters)
        return _map_written_instance(raw, clean_int, updated_parameters=updated)
