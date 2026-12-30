"""Web console API: Health, streams, topics, messages, active jobs, and the live event stream."""

import asyncio
from dataclasses import asdict
import json
from typing import Any, Dict, List, Optional

from fastapi import BackgroundTasks, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from secops_engine_sdk.agents.core.base_adk_agent import llm_credentials_status

from secops_engine_sdk.agents.runtime import (
    DisconnectedSecOpsAdapter as _DisconnectedSecOpsAdapter,  # noqa: F401 - used by tests
    SecOpsRuntime,
)
from fastapi import APIRouter
from secops_engine_sdk.clients.web.deps import RuntimeDep

router = APIRouter()


# --- Request/Response Models ---

class PostMessageRequest(BaseModel):
    stream: str = Field(..., description="Target stream name (e.g. 'detections')")
    topic: str = Field(..., description="Target topic name (e.g. 'rule-proposals')")
    content: str = Field(..., description="Message text in Markdown format")
    sender_handle: str = Field(default="@operator", description="Sender handle")
    sender_type: str = Field(default="user", description="Sender type ('user' or 'agent')")
    proposal_id: Optional[str] = Field(default=None, description="Optional proposal identifier")
    widget: Optional[Dict[str, Any]] = Field(default=None, description="Optional UI widget payload")


# --- API Routes ---

@router.get("/api/health")
async def health_check(rt: RuntimeDep, request: Request) -> Dict[str, Any]:
    """Returns system status, active agents, and open proposals."""
    open_props = rt.proposal_manager.list_proposals(status="OPEN")
    return {
        "status": "healthy",
        "version": request.app.version,
        "agents_online": len(rt.fleet),
        "open_proposals": len(open_props),
        "engine_capabilities": len(rt.engine.registry.list_capabilities()),
        "engine_connected": rt.engine_connected,
        "evidence_fabric_store": rt.evidence_store.__class__.__name__,
        # Booleans only — never expose the credential values themselves.
        "llm_configured": llm_credentials_status()["configured"],
    }


@router.get("/api/streams")
async def list_streams(rt: RuntimeDep) -> List[Dict[str, Any]]:
    """Returns list of streams with nested topics and statistics."""
    return rt.chat_store.list_streams()


@router.get("/api/streams/{stream}/topics")
async def list_stream_topics(rt: RuntimeDep, stream: str) -> List[Dict[str, Any]]:
    """Returns topics for a given stream."""
    return rt.chat_store.list_topics(stream)


@router.get("/api/messages")
async def list_messages(rt: RuntimeDep, 
    stream: str = Query(..., description="Stream name (e.g. 'detections')"),
    topic: Optional[str] = Query(None, description="Topic name filter"),
    limit: int = Query(100, ge=1, le=500),
) -> List[Dict[str, Any]]:
    """Retrieves messages for a stream and topic."""
    messages = rt.chat_store.list_messages(stream=stream, topic=topic, limit=limit)
    return [asdict(m) for m in messages]


ALLOWED_WIDGET_TYPES = frozenset({
    "hitl_proposal_card",
    "log_replay_card",
    "identity_governance_card",
    "rule_decay_card",
    "rule_decay_sync_card",
    "noise_tuning_card",
    "feed_health_card",
    "parser_health_card",
    "unparsed_diagnostic_card",
    "data_table",
    "sql_query_card",
    "gcp_telemetry_card",
    "tenant_drift_card",
    "playbook_health_card",
    "timestamp_integrity_card",
    "rule_conflict_card",
    "rule_conflict_batch_card",
    "rule_audit_card",
    "finops_cost_card",
    "raw_log_search_card",
    "mitre_coverage_card",
})


def _fleet_handles_lower(rt: SecOpsRuntime) -> frozenset:
    """Lower-cased fleet handles (agents a client may not impersonate)."""
    return frozenset(str(h).lower() for h in rt.fleet)


# Zero-width and bidi control characters that make a handle look like another one.
_INVISIBLE_HANDLE_CHARS = dict.fromkeys(
    map(ord, "\u200b\u200c\u200d\u200e\u200f\u2060\ufeff\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"),
    None,
)


def _normalize_sender_handle(raw: Optional[str]) -> str:
    """Normalizes a client-supplied sender handle for impersonation checks (NFKC, no invisibles)."""
    import unicodedata

    handle = unicodedata.normalize("NFKC", raw or "@operator").translate(_INVISIBLE_HANDLE_CHARS).strip()
    if not handle:
        return "@operator"
    if len(handle) > 64 or any(unicodedata.category(ch).startswith("C") for ch in handle):
        raise HTTPException(status_code=400, detail="Invalid sender_handle.")
    return handle


@router.post("/api/messages")
async def post_message(rt: RuntimeDep, 
    body: PostMessageRequest,
    background_tasks: BackgroundTasks,
    request: Request,
) -> Dict[str, Any]:
    """Posts a human operator message and triggers autonomous agent dispatch."""
    # Widgets are rendered as rich cards and are produced only by agents on the server
    # side (chat engine). Human posts never carry one, so reject them outright instead
    # of trying to validate every field of every widget type.
    if body.widget is not None:
        wtype = str(body.widget.get("type") or "").strip() if isinstance(body.widget, dict) else ""
        detail = (
            f"Unsupported widget type '{wtype}'."
            if wtype not in ALLOWED_WIDGET_TYPES
            else "Widgets can only be attached by agents, not posted by operators."
        )
        raise HTTPException(status_code=400, detail=detail)

    clean_handle = _normalize_sender_handle(body.sender_handle)
    if clean_handle.lower() in _fleet_handles_lower(rt) or (
        clean_handle.startswith("@") and clean_handle.lower() != "@operator"
    ):
        raise HTTPException(
            status_code=403,
            detail=f"Cannot post as '{clean_handle}': only '@operator' or a plain operator name is accepted.",
        )
    validated_widget: Optional[Dict[str, Any]] = None

    user_msg = rt.chat_store.add_message(
        stream=body.stream,
        topic=body.topic,
        sender_handle=clean_handle,
        sender_type="user",
        content=body.content,
        proposal_id=body.proposal_id,
        widget=validated_widget,
    )

    background_tasks.add_task(rt.dispatcher.dispatch, user_msg)

    return {
        "status": "sent",
        "message": asdict(user_msg),
    }


@router.delete("/api/messages")
async def clear_messages(rt: RuntimeDep, 
    stream: str = Query(..., description="Target stream name (e.g. 'ingestion')"),
    topic: str = Query(..., description="Target topic name to clear (e.g. 'parser-drops')"),
) -> Dict[str, Any]:
    """Clears all historical messages for a specific stream and topic."""
    cleared = rt.chat_store.clear_topic(stream=stream, topic=topic)
    return {
        "status": "cleared",
        "stream": stream,
        "topic": topic,
        "cleared_count": cleared,
    }


@router.get("/api/jobs/active")
async def get_active_jobs(rt: RuntimeDep, 
    stream: Optional[str] = Query(None, description="Filter by stream name"),
    topic: Optional[str] = Query(None, description="Filter by topic name"),
) -> List[Dict[str, Any]]:
    """Returns currently in-flight agent reasoning and execution jobs."""
    jobs = rt.chat_store.list_active_jobs(stream=stream, topic=topic)
    return [asdict(j) for j in jobs]


@router.get("/api/events")
async def sse_event_stream(rt: RuntimeDep) -> StreamingResponse:
    """Streams real-time messages and proposal events using Server-Sent Events (SSE)."""
    async def event_generator():
        queue = rt.chat_store.subscribe()
        try:
            # Send initial keepalive
            yield f"data: {json.dumps({'type': 'connected'})}\n\n"
            # Send initial active jobs snapshot so reconnecting clients immediately hydrate
            active_jobs = [asdict(j) for j in rt.chat_store.list_active_jobs()]
            yield f"data: {json.dumps({'type': 'active_jobs_snapshot', 'jobs': active_jobs})}\n\n"
            while True:
                event = await queue.get()
                yield f"data: {json.dumps(event)}\n\n"
        except asyncio.CancelledError:
            rt.chat_store.unsubscribe(queue)
        finally:
            rt.chat_store.unsubscribe(queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
