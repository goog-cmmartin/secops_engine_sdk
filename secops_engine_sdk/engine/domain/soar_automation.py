"""Playbooks, integrations, jobs, and marketplace integrations."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

from typing import Any, Dict, List, Optional, Union
from secops_engine_sdk.engine.domain.common import (
    UniversalBatchMixin,
)


class PlaybookType(str, Enum):
    REGULAR = "REGULAR"
    NESTED = "NESTED"
    UNKNOWN = "UNKNOWN"


def coerce_playbook_type(val: Union[PlaybookType, str, None]) -> Optional[PlaybookType]:
    """Coerces a string or PlaybookType into a canonical PlaybookType enum member."""
    if val is None or isinstance(val, PlaybookType):
        return val
    upper = str(val).strip().upper()
    if upper in ("STANDARD", "NORMAL"):
        return PlaybookType.REGULAR
    try:
        return PlaybookType[upper]
    except KeyError:
        try:
            return PlaybookType(upper)
        except ValueError:
            return PlaybookType.UNKNOWN


@dataclass
class PlaybookAttachResult:
    """Result of manually attaching a playbook to one alert of a case."""
    case_id: str
    alert_group_identifier: str
    alert_identifier: str
    playbook_name: str
    playbook_identifier: Optional[str] = None
    run_automatic: bool = True
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PlaybookCategory:
    """SOAR Playbook category/folder taxonomy."""
    id: str
    name: str
    category_state: str = "FULL"
    category_type: str = "REGULAR"
    is_default: bool = False
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PlaybookSummary:
    """Summary card representation of a SOAR Playbook."""
    id: str
    identifier: str
    original_identifier: str
    name: str
    is_enabled: bool
    is_debug_mode: bool
    priority: int
    category_id: int
    category_name: str
    creator: str
    creator_full_name: str
    environments: List[str] = field(default_factory=list)
    playbook_type: PlaybookType = PlaybookType.REGULAR
    has_restricted_environments: bool = False
    creation_time: Optional[datetime] = None
    modification_time: Optional[datetime] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PlaybookTriggerCondition:
    value: str
    match_type: str = "EQUAL"


@dataclass
class PlaybookTrigger:
    id: str
    identifier: str
    trigger_type: str
    logical_operator: str = "AND"
    conditions: List[PlaybookTriggerCondition] = field(default_factory=list)
    reaction_logical_operator: str = "OR"
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PlaybookStepParameter:
    name: str
    value: Optional[str] = None
    is_mandatory: bool = False


@dataclass
class PlaybookStep:
    identifier: str
    original_step_identifier: str
    name: str
    instance_name: str
    integration: str
    action_name: str
    action_provider: str
    step_type: str
    description: str = ""
    is_automatic: bool = True
    is_skippable: bool = False
    auto_skip_on_failure: bool = False
    parameters: List[PlaybookStepParameter] = field(default_factory=list)
    workflow_identifier: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PlaybookDetail:
    """Comprehensive playbook model including trigger and step DAG."""
    id: str
    identifier: str
    name: str
    description: str
    is_enabled: bool
    is_debug_mode: bool
    priority: int
    category_id: int
    category_name: str
    creator: str
    modified_by: Optional[str] = None
    environments: List[str] = field(default_factory=list)
    playbook_type: PlaybookType = PlaybookType.REGULAR
    trigger: Optional[PlaybookTrigger] = None
    steps: List[PlaybookStep] = field(default_factory=list)
    creation_time: Optional[datetime] = None
    modification_time: Optional[datetime] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PlaybookSearchQuery:
    query: Optional[str] = None
    category: Optional[str] = None
    playbook_type: Optional[PlaybookType] = None
    is_enabled: Optional[bool] = None
    environment: Optional[str] = None
    limit: int = 100


@dataclass
class PlaybookBatch(UniversalBatchMixin):
    results: List[PlaybookSummary]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


# -----------------------------------------------------------------------------
# Tier-2: authoritative per-alert playbook *instance* execution records.
# Sourced from legacyPlaybooks:legacyGetWorkflowInstancesCards (summary) and
# legacyGetWorkflowInstance (full run incl. step DAG). Distinct from the Tier-1
# CaseAlertSummary snapshot, these reflect actual run instances keyed by the
# opaque alertGroupIdentifier (alertIdentifier).
# -----------------------------------------------------------------------------


# Playbook step statuses that indicate a step did NOT execute during a run. Any
# other (truthy) status -- COMPLETED, FAILED, TIMED_OUT, etc. -- is treated as
# "executed" (a failed step still ran). Compared case-insensitively.
NON_EXECUTED_STEP_STATUSES = frozenset({
    "",
    "NO_STATUS",
    "PENDING",
    "PENDING_ADDITIONAL_DATA",
    "NOT_STARTED",
    "SKIPPED",
})


def _step_did_execute(status: Optional[str]) -> bool:
    """True if a playbook step's status indicates it actually ran."""
    return (status or "").strip().upper() not in NON_EXECUTED_STEP_STATUSES


@dataclass
class PlaybookInstanceCard:
    """Lightweight summary of a single playbook run instance attached to an alert.

    Returned by ``legacyGetWorkflowInstancesCards``. The ``definition_identifier``
    is the playbook UUID required to drill into the full run via
    ``get_alert_playbook_instance``.
    """
    instance_id: str
    definition_identifier: str
    name: str
    status: Optional[str] = None
    is_enabled: bool = True
    environments: List[str] = field(default_factory=list)
    creation_time: Optional[datetime] = None
    modification_time: Optional[datetime] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PlaybookInstanceRelation:
    """A directed edge in the playbook execution DAG (``stepsRelations`` entry)."""
    from_step: str
    to_step: str
    destination_action_status: Optional[str] = None
    condition: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PlaybookInstanceStep:
    """A single executed step within a playbook run instance.

    Extends the definition-level :class:`PlaybookStep` shape with runtime
    execution state (``status``, timing, result summary).
    """
    identifier: str
    name: str
    status: Optional[str] = None
    action_name: str = ""
    integration: str = ""
    instance_name: str = ""
    is_automatic: bool = True
    result_summary: Optional[str] = None
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PlaybookInstanceRun:
    """Full authoritative record of a playbook run instance against an alert.

    Returned by ``legacyGetWorkflowInstance``. Combines the playbook definition
    with runtime state: the execution DAG (:attr:`relations`) and per-step
    execution status (:attr:`steps`).
    """
    instance_id: str
    identifier: str
    name: str
    case_id: str
    alert_identifier: str
    status: Optional[str] = None
    is_enabled: bool = True
    is_debug_mode: bool = False
    priority: int = 0
    category_name: str = ""
    original_playbook_identifier: Optional[str] = None
    environments: List[str] = field(default_factory=list)
    trigger: Optional["PlaybookTrigger"] = None
    steps: List[PlaybookInstanceStep] = field(default_factory=list)
    relations: List[PlaybookInstanceRelation] = field(default_factory=list)
    creation_time: Optional[datetime] = None
    modification_time: Optional[datetime] = None
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def step_count(self) -> int:
        return len(self.steps)

    @property
    def completed_step_count(self) -> int:
        return sum(1 for s in self.steps if (s.status or "").upper() == "COMPLETED")

    @property
    def executed_step_count(self) -> int:
        """Number of steps that actually ran (any terminal status, incl. failures)."""
        return sum(1 for s in self.steps if _step_did_execute(s.status))

    def executed_path(self) -> List["PlaybookInstanceStep"]:
        """Return only the steps that actually executed, in execution order.

        A playbook *definition* may contain many conditional branches; a single
        *run* traverses only one path through the DAG. This collapses the full
        step list down to the connected subgraph that actually ran, ordered by
        the execution DAG (:attr:`relations`) with ``start_time`` as a tie-break.

        "Executed" means the step has a terminal status (see
        :data:`NON_EXECUTED_STEP_STATUSES`); failed/timed-out steps are included
        because they did run. Steps with no timing and a non-executed status are
        excluded.

        The traversal is defensive against real-world DAG irregularities:
        cycles are broken via a visited-set, executed steps unreachable from a
        root are still appended (ordered by ``start_time``), so the returned list
        always contains exactly the executed steps with no duplicates.
        """
        by_id = {s.identifier: s for s in self.steps}
        executed_ids = {sid for sid, s in by_id.items() if _step_did_execute(s.status)}
        if not executed_ids:
            return []

        # Adjacency restricted to executed->executed edges, preserving edge order.
        adj: Dict[str, List[str]] = {sid: [] for sid in executed_ids}
        indeg: Dict[str, int] = {sid: 0 for sid in executed_ids}
        seen_edge = set()
        for rel in self.relations:
            f, t = rel.from_step, rel.to_step
            if f in executed_ids and t in executed_ids and (f, t) not in seen_edge:
                seen_edge.add((f, t))
                adj[f].append(t)
                indeg[t] += 1

        def _sort_key(sid: str):
            st = by_id[sid].start_time
            if st is not None and st.tzinfo is None:
                st = st.replace(tzinfo=timezone.utc)
            # None start_times sort last but stably.
            return (st is None, st or datetime.max.replace(tzinfo=timezone.utc))

        # Roots: executed steps with no executed predecessor, earliest first.
        roots = sorted([sid for sid in executed_ids if indeg[sid] == 0], key=_sort_key)

        ordered: List[str] = []
        visited: set = set()
        # BFS/DFS hybrid: stable DFS from each root following edge order.
        stack = list(reversed(roots))
        while stack:
            sid = stack.pop()
            if sid in visited:
                continue
            visited.add(sid)
            ordered.append(sid)
            # Push successors in reverse so first edge is processed first.
            for nxt in reversed(adj[sid]):
                if nxt not in visited:
                    stack.append(nxt)

        # Append any executed step not reached via edges (disconnected islands),
        # ordered by start_time to keep chronology sensible.
        leftover = sorted([sid for sid in executed_ids if sid not in visited], key=_sort_key)
        ordered.extend(leftover)

        return [by_id[sid] for sid in ordered]


# =============================================================================
# Milestone 5.4: SOAR Integrations, Instances & Remote Agents Domain Models
# =============================================================================


class IntegrationType(str, Enum):
    RESPONSE = "RESPONSE"
    CUSTOM = "CUSTOM"
    UNKNOWN = "UNKNOWN"


@dataclass
class IntegrationInstance:
    """Represents a configured deployment instance of an integration."""
    identifier: str
    integration_identifier: str
    display_name: str
    environment: str  # e.g. '*' for Global, or 'Default Environment', 'Cymbal'
    is_configured: bool
    is_remote: bool
    is_system_default: bool
    name: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_global(self) -> bool:
        return self.environment == "*"


@dataclass
class IntegrationInstanceAffectedItems:
    """Represents downstream playbooks and resources affected by an integration instance."""
    integration_identifier: str
    instance_identifier: str
    affected_playbooks: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def has_affected_items(self) -> bool:
        return len(self.affected_playbooks) > 0


@dataclass
class IntegrationInstanceDeleteResult:
    """Result of deleting an integration instance."""
    integration_identifier: str
    instance_identifier: str
    success: bool
    message: str
    affected_playbooks_count: int = 0
    deleted_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class IntegrationInstanceParameter:
    """One configuration parameter of an integration instance. Values are never carried here."""
    display_name: str
    property_name: str
    type: str
    is_mandatory: bool
    has_value: bool


@dataclass
class IntegrationInstanceWriteResult:
    """Result of creating an integration instance or updating its parameters."""
    instance: IntegrationInstance
    parameters: List[IntegrationInstanceParameter] = field(default_factory=list)
    updated_parameters: List[str] = field(default_factory=list)

    @property
    def unset_mandatory_parameters(self) -> List[str]:
        return [p.display_name for p in self.parameters if p.is_mandatory and not p.has_value]


@dataclass
class RemoteAgent:
    """Represents a remote proxy execution agent."""
    id: str
    identifier: str
    display_name: str
    agent_state: str  # e.g. ACTIVE, INACTIVE
    environments: List[str] = field(default_factory=list)
    logging_level: str = "ERROR"
    installer_link: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_active(self) -> bool:
        return self.agent_state.upper() == "ACTIVE"


@dataclass
class IntegrationSummary:
    """Lightweight summary card for an integration catalog entry."""
    identifier: str
    display_name: str
    description: str
    version: str
    custom: bool
    certified: bool
    staging: bool
    python_version: str
    integration_type: IntegrationType = IntegrationType.RESPONSE
    instances_count: int = 0
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class IntegrationDetail:
    """Comprehensive details for a specific integration with instances and documentation."""
    identifier: str
    display_name: str
    description: str
    version: str
    custom: bool
    certified: bool
    staging: bool
    python_version: str
    integration_type: IntegrationType = IntegrationType.RESPONSE
    documentation_uri: Optional[str] = None
    categories: List[str] = field(default_factory=list)
    instances: List[IntegrationInstance] = field(default_factory=list)
    remote_agents: List[RemoteAgent] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def configured_instances_count(self) -> int:
        return sum(1 for inst in self.instances if inst.is_configured)

    @property
    def environments_supported(self) -> List[str]:
        return sorted(list(set(inst.environment for inst in self.instances)))


@dataclass
class IntegrationSearchQuery:
    """Multi-facet filter query for integrations."""
    query: Optional[str] = None
    environment: Optional[str] = None
    is_configured: Optional[bool] = None
    is_certified: Optional[bool] = None
    limit: int = 100


@dataclass
class IntegrationBatch(UniversalBatchMixin):
    """Container for integration search and listing results."""
    results: List[IntegrationSummary]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class IntegrationAction:
    """An action defined by an installed SOAR integration (ListIntegrationActions).

    Listing an action does not mean it can run. With instance status included
    (the default), ``configured_environments`` lists the environments that have a
    configured instance of the integration (``"*"`` is global), and ``runnable``
    is True when the action is enabled and such an instance exists.
    """

    name: str
    action_id: str
    integration: str
    display_name: str
    description: str = ""
    enabled: bool = True
    custom: bool = False
    action_type: str = ""
    is_async: bool = False
    timeout_seconds: Optional[int] = None
    async_polling_interval_seconds: Optional[int] = None
    async_total_timeout_seconds: Optional[int] = None
    entity_types: List[str] = field(default_factory=list)
    ai_categories: List[str] = field(default_factory=list)
    author: str = ""
    ai_generated: bool = False
    script_result_name: str = ""
    script: Optional[str] = None
    ai_description: Optional[str] = None
    # Instance status (None when not requested).
    configured_environments: Optional[List[str]] = None
    has_configured_instance: Optional[bool] = None
    runnable: Optional[bool] = None
    raw: Dict[str, Any] = field(default_factory=dict)

    def runnable_in(self, environment: str) -> Optional[bool]:
        """True if enabled and a configured instance covers ``environment`` (or is global)."""
        if self.configured_environments is None:
            return None
        return bool(self.enabled) and ("*" in self.configured_environments or environment in self.configured_environments)


@dataclass
class IntegrationActionBatch(UniversalBatchMixin):
    """Result of listing integration actions."""

    _items_field = "actions"
    actions: List[IntegrationAction]
    integration_id: str = "-"
    instance_status_included: bool = True
    environment: Optional[str] = None
    # True when max_results cut the listing short (more matching actions exist).
    truncated: bool = False
    provenance: Dict[str, Any] = field(default_factory=dict)
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


# =====================================================================
# Milestone 5.5: SOAR Jobs, Job Instances & Execution Logs Domain
# =====================================================================

class JobExecutionStatus(str, Enum):
    """Execution status of a job instance run."""
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    RUNNING = "RUNNING"
    PENDING = "PENDING"
    UNKNOWN = "UNKNOWN"


@dataclass
class JobSummary:
    """Lightweight catalog representation of a SOAR Job."""
    id: str
    name: str
    display_name: str
    description: str = ""
    integration: str = ""
    enabled: bool = False
    cron_expression: Optional[str] = None
    recurring_type: Optional[str] = None
    interval: Optional[int] = None
    timeout: Optional[int] = None
    instances_count: int = 0
    author: Optional[str] = None
    creation_time: Optional[str] = None
    modification_time: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class JobInstance:
    """Runtime instance of a SOAR job deployed to an environment/agent."""
    id: str
    name: str
    display_name: str
    job_id: str
    job_name: str
    integration: str
    environment: Optional[str] = None
    status: str = "UNKNOWN"
    last_run_status: str = "UNKNOWN"
    last_run_time: Optional[str] = None
    remote_agent_id: Optional[str] = None
    schedule_type: Optional[str] = None
    advanced_config: Dict[str, Any] = field(default_factory=dict)
    unique_identifier: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_success(self) -> bool:
        return self.last_run_status.upper() == "SUCCESS"


@dataclass
class JobExecutionLog:
    """Execution run record and output log for a job instance."""
    name: str
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    status: str = "UNKNOWN"
    log_text: str = ""
    job_identifier: str = ""
    integration: str = ""
    job_instance_id: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class JobDetail:
    """Full detail composite for a SOAR job including instances and logs."""
    job: JobSummary
    instances: List[JobInstance] = field(default_factory=list)
    recent_logs: List[JobExecutionLog] = field(default_factory=list)


@dataclass
class JobSearchQuery:
    """Multi-facet filter query for SOAR jobs."""
    query: Optional[str] = None
    integration: Optional[str] = None
    enabled: Optional[bool] = None
    limit: int = 100


@dataclass
class JobBatch(UniversalBatchMixin):
    """Container for job search and listing results."""
    results: List[JobSummary]
    total_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


# --- Milestone 5.8: Content Hub Marketplace Response Integrations Domain Models ---


@dataclass
class MarketplaceIntegrationSummary:
    """Lightweight metadata for a Content Hub Marketplace Response Integration."""
    identifier: str
    title: str
    version: str
    installed_version: str = "0.0"
    installed: bool = False
    update_available: bool = False
    categories: List[str] = field(default_factory=list)
    python_version: str = "V3_11"
    certified: bool = False
    custom: bool = False
    description: str = ""
    documentation_uri: str = ""
    item_update_status: str = "REGULAR"
    resource_name: str = ""


@dataclass
class MarketplaceIntegrationReleaseNote:
    """Version changelog release note for a Marketplace Integration."""
    version: str
    publish_time: str
    changelog_items: List[str] = field(default_factory=list)


@dataclass
class MarketplaceIntegrationDetail:
    """Complete composite for a Marketplace Response Integration."""
    integration: MarketplaceIntegrationSummary
    actions: List[str] = field(default_factory=list)
    connectors: List[str] = field(default_factory=list)
    jobs: List[str] = field(default_factory=list)
    managers: List[str] = field(default_factory=list)
    mapping_rules: List[str] = field(default_factory=list)
    release_notes: List[MarketplaceIntegrationReleaseNote] = field(default_factory=list)
    snapshots: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class MarketplaceCommercialDiff:
    """Commercial version upgrade diff structure for a Marketplace Integration."""
    integration_identifier: str
    version: str
    python_version: str
    actions: List[str] = field(default_factory=list)
    connectors: List[str] = field(default_factory=list)
    jobs: List[str] = field(default_factory=list)
    managers: List[str] = field(default_factory=list)
    diff: Dict[str, Any] = field(default_factory=dict)
    mapping_rules_exist: bool = False
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AffectedDownstreamInstance:
    """Downstream environment integration instance affected by upgrade."""
    display_name: str
    environment: str


@dataclass
class AffectedDownstreamPlaybook:
    """Downstream active SOAR playbook affected by integration upgrade."""
    display_name: str
    environments: List[str] = field(default_factory=list)


@dataclass
class MarketplaceAffectedItems:
    """Downstream dependencies affected by integration upgrade or modification."""
    integration_identifier: str
    affected_instances: List[AffectedDownstreamInstance] = field(default_factory=list)
    affected_playbooks: List[AffectedDownstreamPlaybook] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class MarketplaceIntegrationInstallResult:
    """Result of installing a Marketplace Response Integration into the tenant."""
    identifier: str
    version: str
    staging: bool = False
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class MarketplaceIntegrationSearchQuery:
    """Filter parameters for querying Marketplace Response Integrations."""
    query: Optional[str] = None
    category: Optional[str] = None
    installed: Optional[bool] = None
    update_available: Optional[bool] = None
    certified: Optional[bool] = None
    limit: int = 50


@dataclass
class MarketplaceIntegrationBatch(UniversalBatchMixin):
    """Container for Marketplace Response Integration search results."""
    results: List[MarketplaceIntegrationSummary]
    total_count: int
    installed_count: int
    updates_count: int
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
