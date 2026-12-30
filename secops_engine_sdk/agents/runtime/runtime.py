"""SecOpsRuntime: one place that builds and runs the agent fleet's long-lived objects."""

from dataclasses import dataclass
import logging
from pathlib import Path
from typing import Any, Dict, Optional

from secops_engine_sdk._resources import package_path
from secops_engine_sdk.agents.core.communication_router import get_communication_router
from secops_engine_sdk.agents.core.evidence_store import EvidenceFabricStore, get_evidence_store
from secops_engine_sdk.agents.core.fleet_scheduler import FleetScheduler
from secops_engine_sdk.agents.core.knowledge_store import get_knowledge_store
from secops_engine_sdk.agents.core.lifecycle import SOCLifecycleManager
from secops_engine_sdk.agents.core.materializer import IssueMaterializer
from secops_engine_sdk.agents.core.proposal_manager import ProposalManager
from secops_engine_sdk.agents.core.work_queue import BaseWorkQueue, get_work_queue
from secops_engine_sdk.agents.generated import create_agent_fleet
from secops_engine_sdk.agents.runtime.chat import AgentDispatcher, ChatStore
from secops_engine_sdk.agents.runtime.engine import build_engine
from secops_engine_sdk.engine.facade import SecOpsEngine
from secops_engine_sdk.engine.knowledge_graph import KnowledgeGraphCache
from secops_engine_sdk.state import state_root as default_state_root

logger = logging.getLogger(__name__)

WELCOME_ANNOUNCEMENT = (
    "🚀 **SecOps Multi-Agent Fleet is Online**.\n\n"
    "Welcome to the fleet workspace. You can coordinate with 17 specialized agents across "
    "`#general`, `#detections`, `#ingestion`, `#testing`, `#identity`, and `#soar`.\n\n"
    "Try asking `@rule-troubleshooter analyze ru_0e378636` or `@yaral-optimizer optimize ru_0e378636`!"
)


@dataclass
class SecOpsRuntime:
    """The engine, stores, agent fleet, dispatcher, scheduler and lifecycle manager.

    Build with ``SecOpsRuntime.build()``; call ``prepare()`` once after building,
    then ``start()``/``stop()`` around the period the fleet should run.
    """

    state_root: Path
    engine: SecOpsEngine
    engine_connected: bool
    chat_store: ChatStore
    proposal_manager: ProposalManager
    evidence_store: EvidenceFabricStore
    work_queue: BaseWorkQueue
    issue_materializer: IssueMaterializer
    lifecycle_manager: SOCLifecycleManager
    fleet: Dict[str, Any]
    dispatcher: AgentDispatcher
    knowledge_store: Any
    knowledge_graph_cache: KnowledgeGraphCache
    communication_router: Any
    fleet_scheduler: FleetScheduler

    @classmethod
    def build(cls, state_root: Optional[Path] = None) -> "SecOpsRuntime":
        """Constructs every runtime object in dependency order (no background threads started)."""
        root = Path(state_root) if state_root is not None else default_state_root()
        chat_store = ChatStore(root_dir=root)
        proposal_manager = ProposalManager()
        engine, engine_connected = build_engine()
        evidence_store = get_evidence_store(root_dir=str(root))
        work_queue = get_work_queue(root_dir=str(root))
        issue_materializer = IssueMaterializer()
        lifecycle_manager = SOCLifecycleManager(
            work_queue=work_queue,
            materializer=issue_materializer,
        )
        fleet = create_agent_fleet(
            engine=engine,
            proposal_manager=proposal_manager,
            evidence_store=evidence_store,
            work_queue=work_queue,
            lifecycle_manager=lifecycle_manager,
        )
        dispatcher = AgentDispatcher(
            chat_store=chat_store,
            fleet=fleet,
            engine=engine,
            proposal_manager=proposal_manager,
            evidence_store=evidence_store,
        )
        knowledge_store = get_knowledge_store(root_dir=str(root))
        knowledge_graph_cache = KnowledgeGraphCache(package_path("knowledge"))
        communication_router = get_communication_router(
            work_queue=work_queue,
            chat_store=chat_store,
            knowledge_store=knowledge_store,
        )
        fleet_scheduler = FleetScheduler(
            fleet=fleet,
            evidence_store=evidence_store,
            chat_store=chat_store,
            lifecycle_manager=lifecycle_manager,
            work_queue=work_queue,
            communication_router=communication_router,
            knowledge_store=knowledge_store,
        )
        return cls(
            state_root=root,
            engine=engine,
            engine_connected=engine_connected,
            chat_store=chat_store,
            proposal_manager=proposal_manager,
            evidence_store=evidence_store,
            work_queue=work_queue,
            issue_materializer=issue_materializer,
            lifecycle_manager=lifecycle_manager,
            fleet=fleet,
            dispatcher=dispatcher,
            knowledge_store=knowledge_store,
            knowledge_graph_cache=knowledge_graph_cache,
            communication_router=communication_router,
            fleet_scheduler=fleet_scheduler,
        )

    def prepare(self) -> None:
        """One-time housekeeping after build: consolidate duplicate todos, seed the welcome post."""
        try:
            dedup_stats = self.evidence_store.deduplicate_todos()
            if dedup_stats.get("deleted", 0) > 0:
                logger.info("Consolidated duplicate Gas Town tasks on startup: %s", dedup_stats)
        except Exception as e:  # noqa: BLE001 - housekeeping must not block startup; logged
            logger.warning("Failed to deduplicate todos on startup: %s", e)

        if len(self.chat_store.list_messages("general", "announcements")) == 0:
            self.chat_store.add_message(
                stream="general",
                topic="announcements",
                sender_handle="@secops-dispatcher",
                sender_type="agent",
                content=WELCOME_ANNOUNCEMENT,
            )

    def start(self) -> None:
        """Registers fleet workers and starts the scheduler thread."""
        for agent in self.fleet.values():
            if hasattr(agent, "register_worker"):
                try:
                    agent.register_worker()
                except Exception as reg_err:  # noqa: BLE001 - one agent must not block the fleet; logged
                    logger.warning("Failed to register agent %s: %s", getattr(agent, "handle", "unknown"), reg_err)
        self.fleet_scheduler.start()

    def stop(self) -> None:
        """Stops the scheduler thread."""
        self.fleet_scheduler.stop()
