"""Web console API: Agent fleet listing, agent config, schedules, and manual triggers."""

from typing import Any, Dict, List, Optional

from fastapi import HTTPException, Request

from secops_engine_sdk.agents.core.fleet_scheduler import SCHEDULE_UPDATE_FIELDS

from secops_engine_sdk.agents.runtime import (
    DisconnectedSecOpsAdapter as _DisconnectedSecOpsAdapter,  # noqa: F401 - used by tests
    SecOpsRuntime,
)
import logging
from fastapi import APIRouter
from secops_engine_sdk.clients.web.deps import RuntimeDep
from secops_engine_sdk.clients.web.auth import (
    _resolve_session_operator,
)

# One logger for the web console, so log records keep the historical name.
logger = logging.getLogger("secops_engine_sdk.clients.web.server")

router = APIRouter()


FORBIDDEN_AGENT_CONFIG_KEYS = frozenset({
    "system_instruction",
    "system_prompt",
    "prompt_override",
    "instruction",
    "tools",
    "_tools",
    "capabilities",
    "_capabilities",
})


def _format_cadence(sched: Optional[Dict[str, Any]]) -> str:
    """Operator-facing cadence label.

    "On-Demand" = agent has no schedule; "Manual" = schedule exists but is
    disabled; otherwise "Every Nh" / "Every Nm" (sub-hour intervals).
    """
    if not sched:
        return "On-Demand"
    if not sched.get("enabled"):
        return "Manual"
    hours = sched.get("interval_hours")
    try:
        hours = float(hours)
    except (TypeError, ValueError):
        return "Manual"
    if hours <= 0:
        return "Manual"
    if hours < 1:
        return f"Every {round(hours * 60)}m"
    return f"Every {hours:g}h"


def _serialize_agent(rt: SecOpsRuntime, agent: Any) -> Dict[str, Any]:
    """Serializes an ADK 2 agent into a full specification with prompt and bound SDK tools."""
    sched = None
    try:
        if rt.fleet_scheduler and rt.fleet_scheduler.has_schedule(agent.handle):
            sched = rt.fleet_scheduler.get_schedule(agent.handle)
    except Exception:
        pass

    tools_list = []
    for cap_id, cap in getattr(agent, "_capabilities", {}).items():
        tools_list.append({
            "capability_id": cap.capability_id,
            "name": cap.name,
            "description": cap.description,
            "category": cap.category,
            "domain": cap.domain,
            "mcp_tool_name": cap.mcp_tool_name,
            "kind": cap.kind,
            "cardinality": cap.cardinality,
            "composed": cap.composed,
            "evidence_path": cap.evidence_path,
            "input_schema": cap.input_schema,
            "output_schema": cap.output_schema,
        })

    # Bound callable tool wrappers (e.g. get_task_status)
    bound_tool_names = {c.mcp_tool_name or c.capability_id.replace(".", "_") for c in getattr(agent, "_capabilities", {}).values()}
    builtin_tools = [
        {
            "name": tool_name,
            "description": (getattr(fn, "__doc__", "") or "").strip().split("\n")[0]
        }
        for tool_name, fn in getattr(agent, "_tools", {}).items()
        if tool_name not in bound_tool_names
    ]

    # Applicable ADK modular skills from knowledge/
    applicable_skills = []
    sc = getattr(agent, "skill_catalog", None)
    if sc and hasattr(sc, "skills"):
        agent_caps = set(getattr(agent, "_capabilities", {}).keys())
        for skill_id, skill in sc.skills.items():
            if agent_caps.intersection(skill.capabilities_used):
                applicable_skills.append({
                    "id": skill.id,
                    "title": skill.title,
                    "type": skill.skill_type,
                    "triggers": skill.triggers,
                    "source_path": skill.source_path,
                })

    return {
        "name": agent.name,
        "handle": agent.handle,
        "role": agent.role,
        "subsystem": agent.subsystem,
        "description": agent.description,
        "system_instruction": getattr(agent, "system_instruction", ""),
        "model": agent.model,
        "default_stream": agent.default_stream,
        "default_topic": agent.default_topic,
        "hitl_required": getattr(agent, "hitl_required", True),
        "capabilities": list(getattr(agent, "_capabilities", {}).keys()),
        "tools": tools_list,
        "builtin_tools": builtin_tools,
        "skills": applicable_skills,
        "last_loaded_skill": getattr(agent, "last_loaded_skill", None),
        "cadence": _format_cadence(sched),
        "last_patrol_run_at": sched.get("last_run_at") if sched else None,
        "next_patrol_run_at": sched.get("next_run_at") if sched else None,
    }


@router.get("/api/agents")
async def list_agents(rt: RuntimeDep) -> List[Dict[str, Any]]:
    """Returns details for all specialized agents in the fleet, including prompts and SDK tools."""
    return [_serialize_agent(rt, agent) for agent in rt.fleet.values()]


@router.get("/api/agents/{agent_handle}")
async def get_agent(rt: RuntimeDep, agent_handle: str) -> Dict[str, Any]:
    """Returns detailed specification, prompt, and tools for a specific agent."""
    handle = agent_handle if agent_handle.startswith("@") else f"@{agent_handle}"
    agent = rt.fleet.get(handle)
    if not agent:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_handle}' not found in fleet.")
    return _serialize_agent(rt, agent)


@router.get("/api/configs/agents/{agent_handle}")
async def get_agent_config(rt: RuntimeDep, agent_handle: str) -> Dict[str, Any]:
    """Retrieves runtime configuration and prompt overrides for a specific agent."""
    return rt.evidence_store.get_agent_config(agent_handle)


@router.put("/api/configs/agents/{agent_handle}")
async def update_agent_config(rt: RuntimeDep, 
    agent_handle: str,
    body: Dict[str, Any],
    request: Request,
) -> Dict[str, Any]:
    """Updates validated runtime configuration for a specific agent."""
    operator_actor = getattr(request.state, "operator_id", None) or _resolve_session_operator(request)
    if agent_handle not in rt.fleet:
        raise HTTPException(status_code=404, detail=f"Unknown agent handle '{agent_handle}'.")
    bad_keys = sorted(k for k in body.keys() if str(k).startswith("_") or str(k) in FORBIDDEN_AGENT_CONFIG_KEYS)
    if bad_keys:
        raise HTTPException(
            status_code=400,
            detail=f"Forbidden agent configuration override keys: {bad_keys}",
        )
    # The schedule lives in the same config document and is merged into the scheduler
    # at load time, so schedule fields must go through the validated /schedule route.
    schedule_keys = sorted(k for k in body.keys() if str(k) in SCHEDULE_UPDATE_FIELDS)
    if schedule_keys:
        raise HTTPException(
            status_code=400,
            detail=f"Schedule fields {schedule_keys} must be set via PUT /api/configs/agents/{{handle}}/schedule.",
        )
    logger.info("Operator %s updated runtime config for %s: keys=%s", operator_actor, agent_handle, sorted(body.keys()))
    # Merge rather than replace: the local store overwrites the whole document, which
    # would otherwise wipe the agent's persisted schedule.
    merged_cfg = {**(rt.evidence_store.get_agent_config(agent_handle) or {}), **body}
    rt.evidence_store.save_agent_config(agent_handle, merged_cfg)
    return {"status": "UPDATED", "agent_handle": agent_handle, "updated_by": operator_actor, "config": body}


@router.get("/api/configs/agents/{agent_handle}/schedule")
async def get_agent_schedule(rt: RuntimeDep, agent_handle: str) -> Dict[str, Any]:
    """Retrieves schedule and automation settings for an agent."""
    return rt.fleet_scheduler.get_schedule(agent_handle)


@router.put("/api/configs/agents/{agent_handle}/schedule")
async def update_agent_schedule(rt: RuntimeDep, agent_handle: str, body: Dict[str, Any]) -> Dict[str, Any]:
    """Updates schedule and automation settings for an agent."""
    if agent_handle not in rt.fleet:
        raise HTTPException(status_code=404, detail=f"Unknown agent handle '{agent_handle}'.")
    try:
        return rt.fleet_scheduler.update_schedule(agent_handle, body)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/api/configs/agents/{agent_handle}/trigger")
async def trigger_agent_schedule(rt: RuntimeDep, agent_handle: str) -> Dict[str, Any]:
    """Triggers an immediate on-demand execution of an agent's scheduled task."""
    return await rt.fleet_scheduler.trigger_run_now(agent_handle)
