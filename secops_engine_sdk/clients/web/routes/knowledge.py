"""Web console API: Shift briefings, posture snapshots, knowledge graph, observations."""

import asyncio
from typing import Any, Dict

from fastapi import Query

from secops_engine_sdk.agents.core.knowledge_store import get_knowledge_store
from secops_engine_sdk.engine.knowledge_graph import overlay_agents

from secops_engine_sdk.agents.runtime import (
    DisconnectedSecOpsAdapter as _DisconnectedSecOpsAdapter,  # noqa: F401 - used by tests
    )
import logging
from fastapi import APIRouter
from secops_engine_sdk.clients.web.deps import RuntimeDep

# One logger for the web console, so log records keep the historical name.
logger = logging.getLogger("secops_engine_sdk.clients.web.server")

router = APIRouter()


# --- SOC Institutional Knowledge & Shift Briefing Endpoints ---

@router.get("/api/briefings/shift")
async def get_shift_briefing(rt: RuntimeDep, hours: int = Query(8, ge=1, le=72)) -> Dict[str, Any]:
    """Retrieves or computes a deterministic operational shift briefing."""
    try:
        briefing = rt.engine.generate_shift_briefing(shift_hours=hours)
        return {
            "status": "SUCCESS",
            "briefing": briefing.to_dict(),
        }
    except Exception as e:
        logger.error(f"Error generating shift briefing: {e}", exc_info=True)
        return {"status": "ERROR", "message": str(e)}


@router.get("/api/briefings/posture")
async def get_posture_snapshot(rt: RuntimeDep) -> Dict[str, Any]:
    """Retrieves the current SOC institutional knowledge and posture snapshot."""
    try:
        snapshot = rt.engine.generate_posture_snapshot()
        return {
            "status": "SUCCESS",
            "snapshot": snapshot.to_dict(),
        }
    except Exception as e:
        logger.error(f"Error generating posture snapshot: {e}", exc_info=True)
        return {"status": "ERROR", "message": str(e)}


@router.get("/api/knowledge/graph")
async def knowledge_graph_api(rt: RuntimeDep, include_agents: bool = Query(True)) -> Dict[str, Any]:
    """OKF knowledge graph (docs, links, markdown bodies) plus an optional agent layer.

    Rebuilt whenever knowledge/**/*.md changes; agents link to the docs whose
    ``capabilities_used`` overlap the agent's bound SDK capabilities.
    """
    graph = await asyncio.to_thread(rt.knowledge_graph_cache.graph)
    if not include_agents:
        return graph
    agents = [
        {
            "handle": a.handle,
            "name": a.name,
            "role": a.role,
            "subsystem": a.subsystem,
            "description": a.description,
            "capabilities": list(getattr(a, "_capabilities", {}).keys()),
        }
        for a in rt.fleet.values()
    ]
    return overlay_agents(graph, agents)


@router.get("/api/knowledge/entity/{subject_type}/{subject_id}")
async def get_entity_dossier(rt: RuntimeDep, subject_type: str, subject_id: str) -> Dict[str, Any]:
    """Retrieves synthesized cross-agent operational dossier for an entity."""
    try:
        dossier = rt.engine.get_composite_entity_dossier(subject_type, subject_id)
        return {
            "status": "SUCCESS",
            "dossier": dossier,
        }
    except Exception as e:
        logger.error(f"Error fetching entity dossier: {e}", exc_info=True)
        return {"status": "ERROR", "message": str(e)}


@router.post("/api/briefings/trigger")
async def trigger_briefing(rt: RuntimeDep, hours: int = Query(8, ge=1, le=72)) -> Dict[str, Any]:
    """Manually triggers an immediate shift briefing broadcast to the briefings stream."""
    try:
        briefing = rt.engine.generate_shift_briefing(shift_hours=hours)
        rt.chat_store.add_message(
            stream="briefings",
            topic="shift-briefings",
            sender_handle="@soc-briefing-agent",
            sender_type="agent",
            content=briefing.summary_narrative,
            widget=None,
        )
        return {
            "status": "SUCCESS",
            "message": "Shift briefing triggered and broadcast successfully.",
            "briefing": briefing.to_dict(),
        }
    except Exception as e:
        logger.error(f"Error triggering briefing: {e}", exc_info=True)
        return {"status": "ERROR", "message": str(e)}


@router.get("/api/knowledge/observations")
async def list_observations_endpoint(rt: RuntimeDep, limit: int = Query(50, ge=1, le=200)) -> Dict[str, Any]:
    """Lists recent operational assertions recorded in the SOC Knowledge Store."""
    try:
        store = get_knowledge_store(root_dir=rt.state_root)
        obs_list = store.list_observations(limit=limit)
        return {
            "status": "SUCCESS",
            "observations": [o.to_dict() for o in obs_list],
            "total": len(obs_list),
        }
    except Exception as e:
        logger.error(f"Error listing observations: {e}", exc_info=True)
        return {"status": "ERROR", "message": str(e)}
