"""Web console API: Detection decay, tuning, rule conflicts, and MITRE ATT&CK coverage."""

import asyncio
from typing import Any, Dict, List, Optional

from fastapi import HTTPException, Query


from secops_engine_sdk.agents.runtime import (
    DisconnectedSecOpsAdapter as _DisconnectedSecOpsAdapter,  # noqa: F401 - used by tests
    SecOpsEngineUnavailableError,
)
import logging
from fastapi import APIRouter
from secops_engine_sdk.clients.web.deps import RuntimeDep

# One logger for the web console, so log records keep the historical name.
logger = logging.getLogger("secops_engine_sdk.clients.web.server")

router = APIRouter()


# --- Rule Decay & Fleet Scheduling Endpoints ---

@router.post("/api/decay/sync")
async def run_decay_sync(rt: RuntimeDep, lookback_days: int = Query(90)) -> Dict[str, Any]:
    """Runs full tenant-wide detection rule synchronization, computes DPS scores, and updates Evidence Fabric."""
    agent = rt.fleet.get("@detection-decay-agent")
    if hasattr(agent, "run_decay_synchronization"):
        res = agent.run_decay_synchronization(lookback_days=lookback_days)
        widget = res.get("widget")
        rt.chat_store.add_message(
            stream="detections",
            topic="decay-review",
            sender_handle="@detection-decay-agent",
            sender_type="agent",
            content=(
                f"📊 **Detection Rule Decay Synchronization Completed**\n\n"
                f"- **Audited Rules**: `{res.get('total_rules', 0)}`\n"
                f"- **Broken Compilation**: `{res.get('broken_count', 0)}`\n"
                f"- **Silent (0 Detections / 90d)**: `{res.get('silent_count', 0)}`\n"
                f"- **Stale (>90d unrevised)**: `{res.get('stale_count', 0)}`\n"
                f"- **Average DPS**: `{res.get('average_dps', 0.0)}` / 100\n\n"
                f"Rule operational state, 768-d embeddings, and review rankings updated in Evidence Fabric."
            ),
            widget=widget,
        )
        return res
    return {"status": "ERROR", "message": "@detection-decay-agent not active"}


@router.get("/api/decay/queue")
async def get_decay_queue(rt: RuntimeDep, min_dps: int = Query(0), limit: int = Query(50)) -> List[Dict[str, Any]]:
    """Returns the ranked rule decay review queue from Evidence Fabric."""
    return rt.evidence_store.list_decay_candidates(min_dps=min_dps, limit=limit)


@router.post("/api/decay/audit/{rule_id}")
async def audit_rule_decay(rt: RuntimeDep, rule_id: str, lookback_days: int = Query(90)) -> Dict[str, Any]:
    """Performs an in-depth decay audit on a single rule, including 30-day UDM population checks."""
    agent = rt.fleet.get("@detection-decay-agent")
    if hasattr(agent, "audit_single_rule_decay"):
        return agent.audit_single_rule_decay(rule_id=rule_id, lookback_days=lookback_days)
    return {"status": "ERROR", "message": "@detection-decay-agent not active"}


@router.get("/api/tuning/noisy-rules")
async def get_tuning_noisy_rules(rt: RuntimeDep, lookback_days: int = Query(14), limit: int = Query(20)) -> Dict[str, Any]:
    """Retrieves top noisy detection rules ranked by trigger volume."""
    agent = rt.fleet.get("@detection-tuning-agent")
    if hasattr(agent, "find_noisy_rules"):
        return agent.find_noisy_rules(lookback_days=lookback_days, limit=limit)
    return {"status": "ERROR", "message": "@detection-tuning-agent not active"}


@router.get("/api/tuning/distribution/{rule_id}")
async def get_tuning_distribution(rt: RuntimeDep, rule_id: str, lookback_days: int = Query(14), limit: int = Query(10)) -> Dict[str, Any]:
    """Retrieves field value distribution across users, commands, hostnames, and IPs for a rule."""
    agent = rt.fleet.get("@detection-tuning-agent")
    if hasattr(agent, "get_field_value_distribution"):
        return agent.get_field_value_distribution(rule_id=rule_id, lookback_days=lookback_days, limit=limit)
    return {"status": "ERROR", "message": "@detection-tuning-agent not active"}


@router.get("/api/tuning/samples/{rule_id}")
async def get_tuning_samples(rt: RuntimeDep, rule_id: str, lookback_days: int = Query(14), limit: int = Query(10)) -> Dict[str, Any]:
    """Retrieves correlated multi-attribute detection samples for a rule."""
    agent = rt.fleet.get("@detection-tuning-agent")
    if hasattr(agent, "get_detection_event_samples"):
        return agent.get_detection_event_samples(rule_id=rule_id, lookback_days=lookback_days, limit=limit)
    return {"status": "ERROR", "message": "@detection-tuning-agent not active"}


@router.post("/api/tuning/propose/{rule_id}")
async def propose_tuning(rt: RuntimeDep, rule_id: str, lookback_days: int = Query(14), dominance: float = Query(0.20)) -> Dict[str, Any]:
    """Synthesizes safe multi-factor exclusion, verifies compiler, and posts proposal to chat."""
    agent = rt.fleet.get("@detection-tuning-agent")
    if hasattr(agent, "synthesize_tuning_proposal"):
        res = agent.synthesize_tuning_proposal(rule_id=rule_id, lookback_days=lookback_days, dominance_threshold=dominance)
        proposal_data = res.get("proposal", {})
        widget = res.get("widget")

        p_status = proposal_data.get("tuning_status", "TUNING_PROPOSED")
        rule_name = proposal_data.get("rule_name", rule_id)
        pct = proposal_data.get("noise_reduction_pct", 0.0)
        suppressed = proposal_data.get("projected_suppressed_count", 0)
        total = proposal_data.get("unsuppressed_trigger_count", 0)

        if p_status == "TUNING_PROPOSED":
            rt.chat_store.add_message(
                stream="detections",
                topic="tuning-review",
                sender_handle="@detection-tuning-agent",
                sender_type="agent",
                content=(
                    f"🛡️ **Detection Noise Suppression Proposal Formulated** for `{rule_name}` (`{rule_id}`)\n\n"
                    f"- **Baseline Triggers**: `{total:,}`\n"
                    f"- **Projected Suppressed**: `{suppressed:,}` (**{pct}% noise reduction**)\n"
                    f"- **Preserved Real Alerts**: `{proposal_data.get('preserved_real_alerts', 0):,}`\n"
                    f"- **Compiler Verified**: `{'✅ Yes' if proposal_data.get('compiler_verified') else '❌ Error'}`\n\n"
                    f"Multi-factor exclusion synthesized with strict HITL guardrails preventing detection blinding. Review the unified diff and deploy below."
                ),
                widget=widget,
            )
        else:
            rt.chat_store.add_message(
                stream="detections",
                topic="tuning-review",
                sender_handle="@detection-tuning-agent",
                sender_type="agent",
                content=(
                    f"ℹ️ **Detection Tuning Evaluation for `{rule_name}` (`{rule_id}`)**: `NO_TUNING_NEEDED`\n\n"
                    f"- **Baseline Triggers**: `{total:,}`\n"
                    f"- **Diversity Check**: Triggers are broadly distributed across entities without a dominant benign pattern.\n"
                    f"Forcing an exclusion would risk blinding detection coverage. Rule remains unchanged."
                ),
                widget=widget,
            )
        return res
    return {"status": "ERROR", "message": "@detection-tuning-agent not active"}


# --- Rule Conflict & Overlap Agent Endpoints ---

@router.post("/api/conflicts/audit/{rule_id}")
async def audit_rule_conflicts(rt: RuntimeDep, rule_id: str, limit: int = Query(6)) -> Dict[str, Any]:
    """Audits detection rule for semantic overlaps, contradictions, redundancies, and computes COS."""
    agent = rt.fleet.get("@rule-conflict-agent")
    if hasattr(agent, "audit_rule_conflicts"):
        res = agent.audit_rule_conflicts(rule_id=rule_id, limit=limit)
        rt.chat_store.add_message(
            stream="detections",
            topic="rule-conflicts",
            sender_handle="@rule-conflict-agent",
            sender_display_name="Rule Conflict & Overlap Agent",
            content=f"Completed conflict audit for **{res.get('rule_name', rule_id)}** (Highest COS: {round(res.get('highest_cos', 0))}/100 - {res.get('severity_tier', 'LOW')}).",
            widget=res.get("widget"),
        )
        return res
    return {"status": "ERROR", "message": "@rule-conflict-agent not active"}


@router.post("/api/conflicts/batch")
async def batch_audit_rule_conflicts(rt: RuntimeDep, 
    limit: int = Query(50),
    batch_size: int = Query(10),
    min_cos: float = Query(45.0)
) -> Dict[str, Any]:
    """Executes tenant-wide detection rule conflict audit across deployed active rules."""
    agent = rt.fleet.get("@rule-conflict-agent")
    if hasattr(agent, "batch_audit_rule_conflicts"):
        res = agent.batch_audit_rule_conflicts(limit=limit, batch_size=batch_size, min_cos=min_cos)
        rt.chat_store.add_message(
            stream="detections",
            topic="rule-conflicts",
            sender_handle="@rule-conflict-agent",
            sender_display_name="Rule Conflict & Overlap Agent",
            content=f"Batch conflict audit finished: scanned {res.get('total_rules_scanned', 0)} rules, evaluated {res.get('total_pairs_evaluated', 0)} candidate pairs.",
            widget=res.get("widget"),
        )
        return res
    return {"status": "ERROR", "message": "@rule-conflict-agent not active"}


@router.get("/api/conflicts/similar/{rule_id}")
async def find_similar_rules(rt: RuntimeDep, rule_id: str, limit: int = Query(6)) -> Dict[str, Any]:
    """Finds candidate overlapping or conflicting rules via vector similarity search."""
    agent = rt.fleet.get("@rule-conflict-agent")
    if hasattr(agent, "find_similar_rules"):
        return agent.find_similar_rules(rule_id=rule_id, limit=limit)
    return {"status": "ERROR", "message": "@rule-conflict-agent not active"}


@router.post("/api/conflicts/sync-embeddings")
async def sync_rule_embeddings(rt: RuntimeDep, batch_size: int = Query(50), force: bool = Query(False)) -> Dict[str, Any]:
    """Batch computes and synchronizes vector embeddings for all active tenant rules."""
    agent = rt.fleet.get("@rule-conflict-agent")
    if hasattr(agent, "sync_rule_embeddings"):
        return agent.sync_rule_embeddings(batch_size=batch_size, force=force)
    return {"status": "ERROR", "message": "@rule-conflict-agent not active"}


@router.get("/api/conflicts/list")
async def list_stored_rule_conflicts(rt: RuntimeDep, min_cos: float = Query(0.0), limit: int = Query(50)) -> Dict[str, Any]:
    """Lists historical rule conflict audit records from Evidence Fabric."""
    agent = rt.fleet.get("@rule-conflict-agent")
    if hasattr(agent, "list_stored_rule_conflicts"):
        return agent.list_stored_rule_conflicts(min_cos=min_cos, limit=limit)
    return {"status": "ERROR", "message": "@rule-conflict-agent not active"}


# --- MITRE ATT&CK Strategic Mapping Endpoints ---

@router.get("/api/mitre/profiles")
async def list_mitre_profiles_endpoint(rt: RuntimeDep) -> Dict[str, Any]:
    """Lists available MITRE ATT&CK threat profiles."""
    try:
        profiles = await asyncio.to_thread(rt.engine.list_mitre_threat_profiles)
        return {
            "status": "SUCCESS",
            "profiles": profiles,
            "total": len(profiles),
        }
    except Exception as e:
        logger.error(f"Error listing MITRE threat profiles: {e}", exc_info=True)
        return {"status": "ERROR", "message": str(e)}


@router.get("/api/mitre/coverage")
async def get_mitre_coverage_endpoint(rt: RuntimeDep, 
    profile: str = Query("global_baseline"),
    lookback_days: int = Query(7, ge=1, le=90),
) -> Dict[str, Any]:
    """Evaluates tenant detection rules and live telemetry against MITRE ATT&CK."""
    try:
        assessment = await asyncio.to_thread(
            rt.engine.analyze_mitre_coverage,
            profile_id=profile,
            sync_cache_if_empty=True,
            time_unit="DAY",
            time_value=str(lookback_days),
        )
        return {
            "status": "SUCCESS",
            "assessment": assessment.to_dict(),
        }
    except SecOpsEngineUnavailableError:
        raise
    except Exception as e:
        logger.error(f"Error evaluating MITRE ATT&CK coverage: {e}", exc_info=True)
        return {"status": "ERROR", "message": str(e)}


@router.post("/api/mitre/audit")
async def run_mitre_audit_endpoint(rt: RuntimeDep, 
    profile: str = Query("global_baseline", description="Target industry threat profile"),
    time_unit: str = Query("DAY", description="Telemetry lookback unit"),
    time_value: str = Query("7", description="Lookback quantity string"),
) -> Dict[str, Any]:
    """Executes a strategic MITRE ATT&CK coverage assessment and posts the dashboard card to Fleet Chat."""
    try:
        # Engine work runs off-loop; chat_store.add_message below must stay on
        # the event loop (it fans out via asyncio.Queue.put_nowait).
        assessment = await asyncio.to_thread(
            rt.engine.analyze_mitre_coverage,
            profile_id=profile,
            sync_cache_if_empty=True,
            time_unit=time_unit,
            time_value=time_value,
        )
        rep_dict = assessment.to_dict()
        widget = {
            "type": "mitre_coverage_card",
            "title": f"MITRE ATT&CK Coverage: {assessment.profile_name}",
            "profile_id": assessment.profile_id,
            "profile_name": assessment.profile_name,
            "coverage_score": round(assessment.coverage_score, 2),
            "validated_technique_count": assessment.validated_technique_count,
            "total_rules_evaluated": assessment.total_rules_evaluated,
            "enabled_rules_count": assessment.enabled_rules_count,
            "visibility_tactics_count": assessment.visibility_tactics_count,
            "detection_tactics_count": assessment.detection_tactics_count,
            "blind_tactics": assessment.blind_tactics,
            "critical_techniques_count": len(assessment.critical_techniques),
            "critical_techniques": assessment.critical_techniques[:5],
            "resilient_techniques_count": len(assessment.resilient_techniques),
            "fragile_techniques_count": len(assessment.fragile_techniques),
            "visibility_gaps_count": len(assessment.visibility_gaps),
            "detection_gaps_count": len(assessment.detection_gaps),
            "created_at": assessment.created_at,
        }
        rt.chat_store.add_message(
            stream="threat_intel",
            topic="mitre-coverage",
            sender_handle="@mitre-attack-agent",
            sender_type="agent",
            content=(
                f"🎯 **MITRE ATT&CK Strategic Posture Assessment Completed** for **{assessment.profile_name}**\n\n"
                f"- **Contextual Coverage Score**: **{assessment.coverage_score:.1f}%**\n"
                f"- **Covered Techniques**: `{assessment.validated_technique_count}` across `{assessment.total_rules_evaluated:,}` evaluated rules\n"
                f"- **Tactical Visibility**: `{assessment.visibility_tactics_count} / 14` tactics\n"
                f"- **Detection Coverage**: `{assessment.detection_tactics_count} / 14` tactics\n"
                f"- **Resilient Techniques (≥2 rules)**: `{len(assessment.resilient_techniques)}`\n"
                f"- **Fragile Detections (Single Point of Failure)**: `{len(assessment.fragile_techniques)}`\n"
                f"- **Visibility Gaps**: `{len(assessment.visibility_gaps)}` | **Detection Gaps**: `{len(assessment.detection_gaps)}`\n"
                f"- **Blind Tactics**: `{len(assessment.blind_tactics)}`"
                + (f" (`{', '.join(assessment.blind_tactics)}`)" if assessment.blind_tactics else " (None)")
                + "\n\nInteractive posture matrix and tactical breakdown rendered below."
            ),
            widget=widget,
        )
        return {
            "status": "SUCCESS",
            "assessment": rep_dict,
            "widget": widget,
        }
    except SecOpsEngineUnavailableError:
        raise
    except Exception as e:
        logger.error(f"Error running MITRE ATT&CK audit: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"MITRE audit failed: {e}")


@router.post("/api/mitre/sync")
async def sync_mitre_rules_endpoint(rt: RuntimeDep, 
    force: bool = Query(False),
    include_curated: bool = Query(True),
    max_rules: Optional[int] = Query(None),
) -> Dict[str, Any]:
    """Synchronizes customer and curated detection rules into Firestore with parsed MITRE technique IDs."""
    try:
        res = await asyncio.to_thread(
            rt.engine.sync_mitre_rules,
            force_refresh=force,
            include_curated=include_curated,
            max_rules=max_rules,
        )
        return {
            "status": "SUCCESS",
            "result": res,
        }
    except SecOpsEngineUnavailableError:
        raise
    except Exception as e:
        logger.error(f"Error synchronizing MITRE rules: {e}", exc_info=True)
        return {"status": "ERROR", "message": str(e)}


@router.get("/api/mitre/report")
async def get_mitre_report_endpoint(rt: RuntimeDep, 
    profile: str = Query("global_baseline"),
) -> Dict[str, Any]:
    """Generates executive Markdown report for MITRE ATT&CK posture."""
    try:
        rep = await asyncio.to_thread(rt.engine.generate_mitre_report, profile_id=profile)
        return {
            "status": "SUCCESS",
            "report": rep,
        }
    except Exception as e:
        logger.error(f"Error generating MITRE report: {e}", exc_info=True)
        return {"status": "ERROR", "message": str(e)}


@router.get("/api/mitre/technique/{technique_id}")
async def get_technique_rules_endpoint(rt: RuntimeDep, technique_id: str) -> Dict[str, Any]:
    """Retrieves all detection rules mapped to a specific MITRE ATT&CK technique."""
    try:
        rules = await asyncio.to_thread(rt.engine.get_technique_rules, technique_id)
        return {
            "status": "SUCCESS",
            "technique_id": technique_id,
            "rules": rules,
            "count": len(rules),
        }
    except Exception as e:
        logger.error(f"Error fetching rules for technique {technique_id}: {e}", exc_info=True)
        return {"status": "ERROR", "message": str(e)}
