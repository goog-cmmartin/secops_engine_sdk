"""Web console API: Evidence, rule state and audits, todos, Gas Town overview, escalations, inbox, patrols."""

import asyncio
from datetime import datetime, timezone
import json
import os
from typing import Any, Dict, List, Optional

from fastapi import HTTPException, Query, Request
from pydantic import BaseModel, Field

from secops_engine_sdk.agents.core.base_adk_agent import llm_credentials_status
from secops_engine_sdk.agents.core.proposal_manager import (
    APPLY_STATUS_APPLIED,
    APPLY_STATUS_MANUAL_REQUIRED,
    APPLY_STATUS_MANUALLY_APPLIED,
)
from secops_engine_sdk.agents.core.evidence_store import EvidenceFabricStore
from secops_engine_sdk.agents.core.work_queue import ATTENTION_STATUSES

from secops_engine_sdk.agents.runtime import (
    DisconnectedSecOpsAdapter as _DisconnectedSecOpsAdapter,  # noqa: F401 - used by tests
    SecOpsRuntime,
)
from fastapi import APIRouter
from secops_engine_sdk.state import state_root
from secops_engine_sdk.clients.web.deps import RuntimeDep
from secops_engine_sdk.clients.web._shared import (
    _proposal_to_dict,
)
from secops_engine_sdk.clients.web.auth import (
    OPERATOR_ID_ENV_VAR,
    TRUST_IAP_ENV_VAR,
    _resolve_session_operator,
)

router = APIRouter()


class AckEscalationRequest(BaseModel):
    acked_by: str = Field(default="secops-operator", description="Operator acknowledging the escalation")
    note: Optional[str] = Field(default=None, description="Optional acknowledgement note")


# --- Escalation acknowledgements ---
# Escalations are derived on each /api/gastown/overview call, so operator
# acknowledgements are persisted separately, keyed by escalation id.
# Operator-facing labels for issue states that need a human.
_ATTENTION_LABELS = {
    "NEEDS_HUMAN": "Needs human",
    "BLOCKED": "Blocked",
    "VALIDATION_FAILED": "Validation failed",
    "ROLLED_BACK": "Rolled back",
}


ESCALATION_ACKS_PATH = state_root() / "escalation_acks.json"


def _load_escalation_acks() -> Dict[str, Dict[str, Any]]:
    try:
        return json.loads(ESCALATION_ACKS_PATH.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def _save_escalation_acks(acks: Dict[str, Dict[str, Any]]) -> None:
    ESCALATION_ACKS_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = ESCALATION_ACKS_PATH.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(acks, indent=2, sort_keys=True), encoding="utf-8")
    tmp.replace(ESCALATION_ACKS_PATH)


def _humanize_age(ts: Any) -> Optional[str]:
    """Returns a compact age string (e.g. '42m', '3h', '2d') for an ISO timestamp, or None."""
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    secs = max(0, int((datetime.now(timezone.utc) - dt).total_seconds()))
    if secs < 3600:
        return f"{max(1, secs // 60)}m"
    if secs < 86400:
        return f"{secs // 3600}h"
    return f"{secs // 86400}d"


# --- Evidence Fabric & Dynamic Configuration Endpoints ---

@router.get("/api/evidence")
async def list_evidence(rt: RuntimeDep, 
    limit: int = Query(50, description="Max evidence items to return"),
) -> List[Dict[str, Any]]:
    """Lists recent agent reasoning turns, tool call execution, and evidence provenance."""
    if isinstance(rt.evidence_store, EvidenceFabricStore):
        return rt.evidence_store.list_evidence(limit=limit)
    return []


@router.get("/api/rules/state")
async def list_rules_state(rt: RuntimeDep, 
    limit: int = Query(50, description="Max rules to return"),
) -> List[Dict[str, Any]]:
    """Returns rule operational state, performance, and decay telemetry cached in the Evidence Fabric."""
    return rt.evidence_store.list_rule_states(limit=limit)


@router.get("/api/rules/{rule_id}/state")
async def get_rule_state(rt: RuntimeDep, rule_id: str) -> Dict[str, Any]:
    """Returns operational state and analysis findings for a specific rule."""
    state = rt.evidence_store.get_rule_state(rule_id)
    if not state:
        raise HTTPException(status_code=404, detail=f"Rule state for '{rule_id}' not found in Evidence Fabric.")
    return state


@router.post("/api/rules/audit")
async def run_rule_audit(rt: RuntimeDep, 
    include_curated: bool = Query(True, description="Include Google Curated Rules"),
    sync_embeddings: bool = Query(True, description="Synchronize vector embeddings"),
    lookback_days: int = Query(90, description="Telemetry lookback days"),
    run_conflict_scan: bool = Query(True, description="Scan for rule overlaps and curated shadowing"),
) -> Dict[str, Any]:
    """Executes a unified detection repository health audit across customer and curated rules."""
    report = rt.engine.audit_rules(
        include_curated=include_curated,
        sync_embeddings=sync_embeddings,
        lookback_days=lookback_days,
        run_conflict_scan=run_conflict_scan,
    )
    rep_dict = report.to_dict()
    widget = {
        "type": "rule_audit_card",
        "title": "Detection Repository Health Audit",
        "data": rep_dict,
    }
    rt.chat_store.add_message(
        stream="detections",
        topic="decay-review",
        sender_handle="@detection-decay-agent",
        sender_type="agent",
        content=(
            f"🛡️ **Unified Detection Repository Audit Completed**\n\n"
            f"- **Total Rules Scanned**: `{report.total_rules_scanned}` ({report.customer_rules_count} Customer, {report.curated_rules_count} Curated)\n"
            f"- **Healthy Active**: `{report.healthy_count}`\n"
            f"- **Silent (0 Detections / 90d)**: `{report.silent_decay_count}`\n"
            f"- **Execution Failures**: `{report.failing_count}`\n"
            f"- **Misconfigured Alerting**: `{report.misconfigured_count}`\n"
            f"- **Semantic Conflicts (COS ≥ 75)**: `{report.conflict_count}`\n"
            f"- **Shadowing Curated Rules**: `{report.shadowed_by_curated_count}`\n"
            f"- **Vector Embeddings Synced**: `{report.embeddings_synced_count}`\n\n"
            f"Repository telemetry, conflict matrix, and 768-d vector embeddings updated in Firestore Evidence Fabric."
        ),
        widget=widget,
    )
    return rep_dict


@router.get("/api/rules/audit/latest")
async def get_latest_rule_audit(rt: RuntimeDep) -> Dict[str, Any]:
    """Retrieves the most recent unified rule audit report from Evidence Fabric."""
    latest = rt.evidence_store.get_latest_rule_audit()
    if not latest:
        raise HTTPException(status_code=404, detail="No prior detection rule audit found.")
    return latest


@router.get("/api/todos")
async def list_todos(rt: RuntimeDep, 
    status: Optional[str] = Query("PENDING", description="Filter by status (e.g. PENDING, IN_PROGRESS, RESOLVED)"),
    target_agent: Optional[str] = Query(None, description="Target agent filter (e.g. @yaral-optimizer)"),
) -> List[Dict[str, Any]]:
    """Lists pending cross-agent remediation tasks and optimization requests."""
    return rt.evidence_store.list_todos(status=status, target_agent=target_agent)


@router.get("/api/todos/{todo_id}")
async def get_todo_by_id(rt: RuntimeDep, todo_id: str) -> Dict[str, Any]:
    """Retrieves a single remediation task by ID."""
    todo = rt.evidence_store.get_todo(todo_id)
    if not todo:
        raise HTTPException(status_code=404, detail=f"Task {todo_id} not found")
    return todo


@router.delete("/api/todos/{todo_id}")
async def delete_todo_by_id(rt: RuntimeDep, todo_id: str) -> Dict[str, Any]:
    """Deletes a remediation task by ID."""
    deleted = rt.evidence_store.delete_todo(todo_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Task {todo_id} not found")
    return {"status": "DELETED", "todo_id": todo_id}


class UpdateTodoStatusRequest(BaseModel):
    status: str = Field(..., description="Target status: PENDING, IN_PROGRESS, RESOLVED, DISMISSED")
    resolution: Optional[str] = Field(None, description="Resolution note or dismissal explanation")
    resolved_by: Optional[str] = Field("secops-operator", description="Operator or agent resolving task")


@router.patch("/api/todos/{todo_id}")
async def update_todo_status_endpoint(rt: RuntimeDep, 
    todo_id: str,
    body: UpdateTodoStatusRequest,
    request: Request,
) -> Dict[str, Any]:
    """Updates the status of a remediation task."""
    operator_actor = getattr(request.state, "operator_id", None) or _resolve_session_operator(request)
    todo = rt.evidence_store.get_todo(todo_id)
    if not todo:
        raise HTTPException(status_code=404, detail=f"Task {todo_id} not found")
    rt.evidence_store.update_todo_status(
        todo_id=todo_id,
        status=body.status,
        resolved_by=operator_actor,
        resolution=body.resolution,
    )
    return {"status": "SUCCESS", "todo_id": todo_id, "new_status": body.status}


@router.post("/api/todos/deduplicate")
async def deduplicate_todos_endpoint(rt: RuntimeDep) -> Dict[str, Any]:
    """Consolidates duplicate open tasks by resource and action type, merging sightings."""
    stats = rt.evidence_store.deduplicate_todos()
    return {"status": "SUCCESS", "stats": stats}


class CreateTodoRequest(BaseModel):
    title: str
    target_agent: str
    target_resource_id: str
    action_type: str
    rationale: str
    payload: Dict[str, Any] = Field(default_factory=dict)


@router.post("/api/todos")
async def create_todo(rt: RuntimeDep, body: CreateTodoRequest) -> Dict[str, Any]:
    """Submits a new cross-agent remediation task into the Evidence Fabric."""
    todo_id = f"todo_{int(datetime.now(timezone.utc).timestamp() * 1000)}"
    task_dict = {
        "todo_id": todo_id,
        "title": body.title,
        "target_agent": body.target_agent,
        "target_resource_id": body.target_resource_id,
        "action_type": body.action_type,
        "rationale": body.rationale,
        "payload": body.payload,
        "status": "PENDING",
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    rt.evidence_store.save_todo(todo_id, task_dict)
    return {"status": "CREATED", "todo_id": todo_id, "task": task_dict}


# --- Gas Town Control Center & Board Endpoints ---

@router.get("/api/gastown/overview")
async def get_gastown_overview(rt: RuntimeDep) -> Dict[str, Any]:
    """Returns Gas Town control center summary, active convoys, and escalations."""
    open_props = rt.proposal_manager.list_proposals(status="OPEN")
    merged_props = rt.proposal_manager.list_proposals(status="MERGED")
    rejected_props = rt.proposal_manager.list_proposals(status="REJECTED")
    todos_pending = rt.evidence_store.list_todos(status="PENDING")
    todos_in_progress = rt.evidence_store.list_todos(status="IN_PROGRESS")
    todos_resolved = rt.evidence_store.list_todos(status="RESOLVED")

    llm_status = llm_credentials_status()
    schedules_by_agent = {
        s.get("agent_handle"): s
        for s in rt.fleet_scheduler.list_schedules()
        if isinstance(s, dict) and s.get("agent_handle")
    }

    dispatcher_msgs = [
        m for m in rt.chat_store.list_messages("general")
        if getattr(m, "sender_handle", "") == "@secops-dispatcher"
    ]
    mayor_last_ts = getattr(dispatcher_msgs[-1], "created_at", None) if dispatcher_msgs else None
    mayor_age = _humanize_age(mayor_last_ts)

    # Mayor Status
    mayor = {
        "title": "The Mayor (@secops-dispatcher)",
        "handle": "@secops-dispatcher",
        "coordinator": "@secops-dispatcher",
        "is_attached": bool(llm_status["configured"]),
        "activity": "Active" if llm_status["configured"] else "Unconfigured",
        "runtime": "Google ADK 2 & GEAP Engine",
        "last_activity": f"{mayor_age} ago" if mayor_age else None,
    }

    # Deacon Health
    health = rt.fleet_scheduler.get_deacon_status()

    # Summary stats
    summary = {
        "polecat_count": len(rt.fleet),
        "hook_count": None,  # no live data-source count wired yet; UI shows "—"
        "issue_count": len(open_props) + len(todos_pending),
        "convoy_count": None,  # set from the convoy list below
        "escalation_count": 0,  # Updated dynamically below based on actual high-risk items
        "open_proposals": len(open_props),
        "merged_proposals": len(merged_props),
    }

    def _build_convoy(
        *,
        convoy_id: str,
        title: str,
        primary_agent: str,
        assignees: List[str],
        stream: str,
        topic: str,
        action_prompt: str,
        ready_count: int,
        active_count: int,
        done_count: int,
        timestamps: List[Any],
    ) -> Dict[str, Any]:
        total = ready_count + active_count + done_count
        pct = int((done_count / total) * 100) if total > 0 else 0
        if ready_count + active_count > 0:
            work_status = "active"
        elif done_count > 0:
            work_status = "complete"
        else:
            work_status = "idle"
        sched = schedules_by_agent.get(primary_agent) or {}
        candidate_ts = [t for t in timestamps if t]
        if sched.get("last_run_at"):
            candidate_ts.append(sched["last_run_at"])
        latest_age = None
        if candidate_ts:
            latest_age = _humanize_age(max(str(t) for t in candidate_ts))
        return {
            "id": convoy_id,
            "title": title,
            "work_status": work_status,
            "progress": f"{done_count}/{total}",
            "progress_pct": pct,
            "work_done": done_count,
            "primary_agent": primary_agent,
            "stream": stream,
            "topic": topic,
            "action_prompt": action_prompt,
            "assignees": assignees,
            "ready_beads": ready_count,
            "in_progress": active_count,
            "last_activity": f"{latest_age} ago" if latest_age else None,
        }

    def _agent_todos(items: List[Dict[str, Any]], handles: set[str], keyword: str = "") -> List[Dict[str, Any]]:
        matched: List[Dict[str, Any]] = []
        for t in items:
            if t.get("target_agent") in handles or (keyword and keyword in str(t.get("action_type", "")).lower()):
                matched.append(t)
        return matched

    decay_handles = {"@detection-decay-agent", "@yaral-optimizer"}
    decay_ready = _agent_todos(todos_pending, decay_handles, "decay")
    decay_active = _agent_todos(todos_in_progress, decay_handles, "decay")
    decay_done = _agent_todos(todos_resolved, decay_handles, "decay")

    tuning_handles = {"@detection-tuning-agent"}
    tuning_active = _agent_todos(todos_in_progress, tuning_handles, "tune")

    feed_handles = {"@feed-agent"}
    feed_ready = _agent_todos(todos_pending, feed_handles, "feed")
    feed_active = _agent_todos(todos_in_progress, feed_handles, "feed")
    feed_done = _agent_todos(todos_resolved, feed_handles, "feed")

    parser_handles = {"@parser-doctor"}
    parser_ready = _agent_todos(todos_pending, parser_handles, "parser")
    parser_active = _agent_todos(todos_in_progress, parser_handles, "parser")
    parser_done = _agent_todos(todos_resolved, parser_handles, "parser")

    convoys = [
        _build_convoy(
            convoy_id="convoy-rule-decay",
            title="Detection Rule Decay & 90-Day Telemetry Sync",
            primary_agent="@detection-decay-agent",
            assignees=["@detection-decay-agent", "@yaral-optimizer"],
            stream="detections",
            topic="decay-review",
            action_prompt="@detection-decay-agent list decay queue",
            ready_count=len(decay_ready),
            active_count=len(decay_active),
            done_count=len(decay_done),
            timestamps=[t.get("updated_at") or t.get("created_at") for t in (decay_ready + decay_active + decay_done)],
        ),
        _build_convoy(
            convoy_id="convoy-noise-suppression",
            title="Alert Noise Tuning & Exception Rule Generation",
            primary_agent="@detection-tuning-agent",
            assignees=["@detection-tuning-agent"],
            stream="detections",
            topic="tuning-review",
            action_prompt="@detection-tuning-agent find noisy rules",
            ready_count=len(open_props),
            active_count=len(tuning_active),
            done_count=len(merged_props),
            timestamps=[
                getattr(p, "updated_at", None) or getattr(p, "created_at", None)
                for p in (open_props + merged_props)
            ] + [t.get("updated_at") or t.get("created_at") for t in tuning_active],
        ),
        _build_convoy(
            convoy_id="convoy-ingestion-sla",
            title="Chronicle Health Hub Ingestion SLAs (<4h)",
            primary_agent="@feed-agent",
            assignees=["@feed-agent"],
            stream="ingestion",
            topic="feed-health",
            action_prompt="@feed-agent audit feeds",
            ready_count=len(feed_ready),
            active_count=len(feed_active),
            done_count=len(feed_done),
            timestamps=[t.get("updated_at") or t.get("created_at") for t in (feed_ready + feed_active + feed_done)],
        ),
        _build_convoy(
            convoy_id="convoy-parser-drift",
            title="Logstash CBN Extension Drift & Drop Codes",
            primary_agent="@parser-doctor",
            assignees=["@parser-doctor"],
            stream="ingestion",
            topic="parser-drops",
            action_prompt="@parser-doctor audit parsers",
            ready_count=len(parser_ready),
            active_count=len(parser_active),
            done_count=len(parser_done),
            timestamps=[t.get("updated_at") or t.get("created_at") for t in (parser_ready + parser_active + parser_done)],
        ),
    ]

    summary["convoy_count"] = len(convoys)

    # Escalations
    escalations = []
    for p in open_props:
        if p.risk_level in ("HIGH", "CRITICAL"):
            escalations.append({
                "id": f"esc_{p.id}",
                "severity": p.risk_level.lower(),
                "title": f"High Risk Mutation: {p.title}",
                "issue_id": p.id,
                "target": p.target_resource_id or "Detection Rule",
                "escalated_by": p.author,
                "stream": "detections",
                "topic": "rule-proposals",
                "action_prompt": f"@secops-dispatcher review proposal {p.id}",
                "created_at": p.created_at,
                "age": _humanize_age(p.created_at),
            })
    if not escalations:
        for t in todos_pending:
            if str(t.get("priority", "")).upper() in ("HIGH", "CRITICAL"):
                escalations.append({
                    "id": f"esc_{t.get('todo_id')}",
                    "severity": str(t.get("priority", "high")).lower(),
                    "title": t.get("title", "High Priority Operational Task"),
                    "issue_id": t.get("todo_id"),
                    "target": t.get("target_resource_id") or "SecOps Resource",
                    "escalated_by": t.get("target_agent", "@secops-dispatcher"),
                    "stream": t.get("stream", "detections"),
                    "topic": t.get("topic", "general"),
                    "action_prompt": t.get("action_prompt", ""),
                    "created_at": t.get("created_at"),
                    "age": _humanize_age(t.get("created_at")),
                })
    # Issues the fleet gave up on (or a human blocked) are escalations too: no worker will pick them up.
    all_issues = rt.work_queue.list_issues(limit=500)
    for i in all_issues:
        if i.status not in ATTENTION_STATUSES:
            continue
        last = next((a for a in reversed(i.attempts) if isinstance(a, dict)), {})
        escalations.append({
            # Attempt count in the id: a re-escalation after requeue needs a fresh ack.
            "id": f"esc_{i.id}-a{len(i.attempts)}",
            "severity": "critical" if str(i.severity).upper() == "CRITICAL" else "high",
            "title": f"{_ATTENTION_LABELS.get(i.status, i.status)}: {i.problem.title or i.id}",
            "details": last.get("notes", ""),
            "issue_id": i.id,
            "soc_issue": True,
            "target": ", ".join(i.problem.affected_objects or []) or i.problem.target_resource_id or "",
            "escalated_by": last.get("actor") or i.routing.claimed_by or "@fleet-worker",
            "created_at": i.updated_at,
            "age": _humanize_age(i.updated_at),
        })
    acks = _load_escalation_acks()
    for esc in escalations:
        ack = acks.get(esc["id"])
        esc["acked"] = ack is not None
        esc["acked_by"] = ack.get("acked_by") if ack else None
        esc["acked_at"] = ack.get("acked_at") if ack else None
    summary["escalation_count"] = sum(1 for e in escalations if not e["acked"])
    summary["escalation_total"] = len(escalations)

    top = all_issues[:50]
    # Never truncate away issues that need a human, whatever their priority.
    top_ids = {i.id for i in top}
    attention = [i for i in all_issues if i.status in ATTENTION_STATUSES and i.id not in top_ids]
    soc_issues = [i.to_dict() for i in top + attention]
    soc_workers = [w.to_dict() for w in rt.work_queue.list_workers(active_only=False)]
    active_leases_count = sum(1 for i in soc_issues if i.get("lease") and i.get("status") in ["LEASED", "CLAIMED", "EXECUTING", "VALIDATING"])
    summary["soc_issues_count"] = len(soc_issues)
    summary["needs_attention_count"] = sum(1 for i in soc_issues if i.get("status") in ATTENTION_STATUSES)
    summary["soc_leases_active"] = active_leases_count
    summary["soc_workers_count"] = len(soc_workers)
    summary["issue_count"] = len(open_props) + len(todos_pending) + len([i for i in soc_issues if i.get("status") != "CLOSED"])

    return {
        "mayor": mayor,
        "health": health,
        "summary": summary,
        "convoys": convoys,
        "escalations": escalations,
        "todos_pending": todos_pending,
        "todos_in_progress": todos_in_progress,
        "todos_resolved": todos_resolved,
        "soc_issues": soc_issues,
        "soc_workers": soc_workers,
        "soc_leases_active": active_leases_count,
    }


@router.post("/api/gastown/escalations/{escalation_id}/ack")
async def ack_escalation(
    escalation_id: str,
    body: AckEscalationRequest,
    request: Request,
) -> Dict[str, Any]:
    """Records an operator acknowledgement for an escalation (persisted across restarts)."""
    if not escalation_id.startswith("esc_"):
        raise HTTPException(status_code=400, detail="Invalid escalation id.")
    session_bound = bool(
        os.environ.get(OPERATOR_ID_ENV_VAR, "").strip()
        or os.environ.get(TRUST_IAP_ENV_VAR, "").strip().lower() in ("1", "true", "yes")
    )
    operator_actor = getattr(request.state, "operator_id", None) or _resolve_session_operator(request)
    if not session_bound and body.acked_by and body.acked_by.strip():
        cand = body.acked_by.strip()
        if cand.startswith("@"):
            raise HTTPException(
                status_code=403,
                detail={"code": "HUMAN_REQUIRED", "message": "Agent handles cannot acknowledge escalations."},
            )
        operator_actor = cand[:64]
    acks = _load_escalation_acks()
    record = {
        "acked_by": operator_actor,
        "acked_at": datetime.now(timezone.utc).isoformat(),
        "note": body.note,
    }
    acks[escalation_id] = record
    _save_escalation_acks(acks)
    return {"id": escalation_id, "acked": True, **record}


# --- Operator Inbox ---
# Everything that stops moving until a human acts, in one list. Snoozing reuses
# the escalation ack store: keys embed what would make the item "new again"
# (issue attempt count, proposal phase), so a snoozed item resurfaces on change.

_INBOX_GROUP_ORDER = {"decide": 0, "apply": 1, "unstick": 2}


_SEVERITY_RANK = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 0}


def _parse_ts(ts: Any) -> Optional[datetime]:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _inbox_item(kind: str, group: str, severity: str, waiting_since: Any, **fields: Any) -> Dict[str, Any]:
    sev = str(severity or "MEDIUM").upper()
    if sev not in _SEVERITY_RANK:
        sev = "MEDIUM"
    return {
        "kind": kind,
        "group": group,
        "severity": sev,
        "escalated": sev in ("HIGH", "CRITICAL"),
        "waiting_since": waiting_since,
        "age": _humanize_age(waiting_since),
        **fields,
    }


def _build_inbox_items(rt: SecOpsRuntime) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    for p in rt.proposal_manager.list_proposals(status="OPEN"):
        items.append(_inbox_item(
            "proposal_review", "decide", p.risk_level, p.created_at,
            id=f"proposal:{p.id}",
            # Same key as the Escalations tab, so ack there == snooze here.
            snooze_key=f"esc_{p.id}",
            title=p.title or p.id,
            target=p.target_resource_id or "",
            agent=p.author or "",
            proposal=_proposal_to_dict(p),
        ))
    for p in rt.proposal_manager.list_proposals(status="MERGED"):
        if p.apply_status != APPLY_STATUS_MANUAL_REQUIRED:
            continue
        items.append(_inbox_item(
            "manual_apply", "apply", p.risk_level, p.merged_at or p.updated_at,
            id=f"apply:{p.id}",
            snooze_key=f"esc_{p.id}-apply",
            title=p.title or p.id,
            target=p.target_resource_id or "",
            agent=p.author or "",
            proposal=_proposal_to_dict(p),
        ))
    for i in rt.work_queue.list_issues(limit=500):
        if i.status not in ATTENTION_STATUSES:
            continue
        attempts = [a for a in i.attempts if isinstance(a, dict)]
        last = attempts[-1] if attempts else {}
        items.append(_inbox_item(
            "issue_attention", "unstick", i.severity, i.updated_at,
            id=f"issue:{i.id}",
            snooze_key=f"esc_{i.id}-a{len(i.attempts)}",
            title=i.problem.title or i.id,
            target=", ".join(i.problem.affected_objects or []),
            agent=last.get("actor") or i.routing.claimed_by or "",
            status_label=_ATTENTION_LABELS.get(i.status, i.status),
            issue={
                "id": i.id,
                "type": i.type,
                "plane": i.plane,
                "status": i.status,
                "description": i.problem.description,
                "active_proposal_id": i.active_proposal_id,
                "attempt_count": len(attempts),
                "attempts": attempts[-5:],
            },
        ))
    acks = _load_escalation_acks()
    for item in items:
        ack = acks.get(item["snooze_key"])
        item["snoozed"] = ack is not None
        item["snoozed_at"] = ack.get("acked_at") if ack else None

    def sort_key(item: Dict[str, Any]):
        ts = _parse_ts(item["waiting_since"])
        return (
            _INBOX_GROUP_ORDER[item["group"]],
            -_SEVERITY_RANK[item["severity"]],
            ts.timestamp() if ts else float("inf"),
        )

    items.sort(key=sort_key)
    return items


def _inbox_recent(rt: SecOpsRuntime, since: datetime, items: List[Dict[str, Any]]) -> Dict[str, Any]:
    """What changed since the operator last looked, from recorded timestamps only."""
    def after(ts: Any) -> bool:
        dt = _parse_ts(ts)
        return dt is not None and dt > since

    merged = rt.proposal_manager.list_proposals(status="MERGED")
    rejected = rt.proposal_manager.list_proposals(status="REJECTED")
    closed = rt.work_queue.list_issues(status="CLOSED", limit=500)
    return {
        "since": since.isoformat(),
        "auto_applied": sum(1 for p in merged if p.apply_status == APPLY_STATUS_APPLIED and after(p.merged_at)),
        "manually_applied": sum(1 for p in merged if p.apply_status == APPLY_STATUS_MANUALLY_APPLIED and after(p.applied_at)),
        "rejected": sum(1 for p in rejected if after(p.updated_at)),
        "issues_closed": sum(1 for i in closed if after(i.closed_at)),
        "new_items": sum(1 for it in items if after(it["waiting_since"])),
    }


@router.get("/api/inbox")
async def get_inbox(rt: RuntimeDep, 
    since: Optional[str] = Query(None, description="ISO timestamp of the operator's last visit, for the 'since you last looked' summary"),
) -> Dict[str, Any]:
    """Everything waiting on a human: changes to decide, changes to apply by hand, issues the fleet gave up on."""
    items = await asyncio.to_thread(_build_inbox_items, rt)
    active = [i for i in items if not i["snoozed"]]
    counts = {g: sum(1 for i in active if i["group"] == g) for g in _INBOX_GROUP_ORDER}
    counts["total"] = len(active)
    counts["escalated"] = sum(1 for i in active if i["escalated"])
    counts["snoozed"] = len(items) - len(active)
    since_dt = _parse_ts(since)
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "counts": counts,
        "items": items,
        "recent": await asyncio.to_thread(_inbox_recent, rt, since_dt, items) if since_dt else None,
    }


@router.delete("/api/gastown/escalations/{escalation_id}/ack")
async def unack_escalation(escalation_id: str) -> Dict[str, Any]:
    """Clears an acknowledgement (un-snoozes an inbox item)."""
    if not escalation_id.startswith("esc_"):
        raise HTTPException(status_code=400, detail="Invalid escalation id.")
    acks = _load_escalation_acks()
    removed = acks.pop(escalation_id, None) is not None
    if removed:
        _save_escalation_acks(acks)
    return {"id": escalation_id, "acked": False, "removed": removed}


# --- Deacon Patrol Endpoints ---

@router.get("/api/gastown/patrols")
async def get_gastown_patrols(rt: RuntimeDep) -> Dict[str, Any]:
    """Returns configured Deacon patrol schedules, health telemetry, and recent execution history."""
    return {
        "deacon": rt.fleet_scheduler.get_deacon_status(),
        "schedules": rt.fleet_scheduler.list_schedules(),
    }


@router.post("/api/gastown/patrols/run-all")
async def trigger_gastown_patrol_all(rt: RuntimeDep) -> Dict[str, Any]:
    """Triggers an immediate autonomous patrol run across all enabled agents."""
    return await rt.fleet_scheduler.trigger_patrol_all()


@router.post("/api/gastown/patrols/{agent_handle}/run")
async def trigger_gastown_agent_patrol(rt: RuntimeDep, agent_handle: str) -> Dict[str, Any]:
    """Triggers an immediate autonomous patrol run for a specific agent."""
    return await rt.fleet_scheduler.trigger_run_now(agent_handle)
