"""Web console API: Feed and parser health, unparsed log diagnosis, log cost, labels and namespaces."""

import asyncio
from typing import Any, Dict, Optional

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


# --- Ingestion Feeds & Parser Health Endpoints ---

_cached_feed_audit: Optional[Dict[str, Any]] = None


_cached_parser_audit: Optional[Dict[str, Any]] = None


@router.get("/api/feeds")
async def list_feeds_health(rt: RuntimeDep, lookback_days: int = Query(7), refresh: bool = Query(False)) -> Dict[str, Any]:
    """Returns feeds inventory and health assessment."""
    global _cached_feed_audit
    if _cached_feed_audit and not refresh:
        return {
            "status": "SUCCESS",
            "summary": _cached_feed_audit.get("summary", {}),
            "feeds": _cached_feed_audit.get("findings", []),
        }
    agent = rt.fleet.get("@feed-agent")
    if hasattr(agent, "audit_feeds"):
        res = await asyncio.to_thread(agent.audit_feeds, lookback_days=lookback_days)
        _cached_feed_audit = res
        return {
            "status": "SUCCESS",
            "summary": res.get("summary", {}),
            "feeds": res.get("findings", []),
        }
    return {"status": "ERROR", "message": "@feed-agent not active", "feeds": [], "summary": {}}


@router.get("/api/feeds/audit")
async def audit_feed_health_get_disallowed() -> Dict[str, Any]:
    """Blocks state-mutating audit execution over cookie-authenticated GET."""
    raise HTTPException(status_code=405, detail="Method Not Allowed; use POST /api/feeds/audit.")


@router.post("/api/feeds/audit")
async def audit_feed_health(rt: RuntimeDep, lookback_days: int = Query(7)) -> Dict[str, Any]:
    """Audits ingestion feeds and posts findings to #ingestion > feed-health."""
    global _cached_feed_audit
    agent = rt.fleet.get("@feed-agent")
    if hasattr(agent, "audit_feeds"):
        res = await asyncio.to_thread(agent.audit_feeds, lookback_days=lookback_days)
        _cached_feed_audit = res
        widget = res.get("widget")
        summary = res.get("summary", {})
        rt.chat_store.add_message(
            stream="ingestion",
            topic="feed-health",
            sender_handle="@feed-agent",
            sender_type="agent",
            content=(
                f"📡 **Ingestion Feed Health Audit Completed**\n\n"
                f"- **Total Feeds Audited**: `{summary.get('total_feeds_audited', 0)}`\n"
                f"- **Healthy Feeds**: `{summary.get('healthy_count', 0)}`\n"
                f"- **Irregular / Warn**: `{summary.get('irregular_count', 0)}`\n"
                f"- **Failed / Degraded**: `{summary.get('failed_count', 0)}`\n"
                f"- **High Latency (P95 > 4h)**: `{summary.get('high_latency_count', 0)}`\n"
                f"- **Quota Rejections**: `{'Yes' if summary.get('quota_rejections_detected') else 'None'}`\n\n"
                f"Inspection results and transport telemetry evaluated against Health Hub."
            ),
            widget=widget,
        )
        return res
    return {"status": "ERROR", "message": "@feed-agent not active"}


@router.get("/api/feeds/{feed_id}")
async def get_feed_details(rt: RuntimeDep, feed_id: str) -> Dict[str, Any]:
    """Retrieves full feed configuration details."""
    agent = rt.fleet.get("@feed-agent")
    if hasattr(agent, "get_feed_details"):
        return agent.get_feed_details(feed_id)
    return {"status": "ERROR", "message": "@feed-agent not active"}


@router.get("/api/parsers")
async def list_parsers_health(rt: RuntimeDep, lookback_days: int = Query(7), refresh: bool = Query(False)) -> Dict[str, Any]:
    """Returns parsers inventory and health assessment."""
    global _cached_parser_audit
    if _cached_parser_audit and not refresh:
        return {
            "status": "SUCCESS",
            "summary": _cached_parser_audit.get("summary", {}),
            "parsers": _cached_parser_audit.get("findings", []),
        }
    agent = rt.fleet.get("@parser-doctor")
    if hasattr(agent, "audit_parsers"):
        res = await asyncio.to_thread(agent.audit_parsers, lookback_days=lookback_days)
        _cached_parser_audit = res
        return {
            "status": "SUCCESS",
            "summary": res.get("summary", {}),
            "parsers": res.get("findings", []),
        }
    return {"status": "ERROR", "message": "@parser-doctor not active", "parsers": [], "summary": {}}


@router.post("/api/parsers/audit")
async def audit_parser_health(rt: RuntimeDep, lookback_days: int = Query(7)) -> Dict[str, Any]:
    """Audits SIEM parsers and extensions and posts findings to #ingestion > parser-drops."""
    global _cached_parser_audit
    agent = rt.fleet.get("@parser-doctor")
    if hasattr(agent, "audit_parsers"):
        res = await asyncio.to_thread(agent.audit_parsers, lookback_days=lookback_days)
        _cached_parser_audit = res
        widget = res.get("widget")
        summary = res.get("summary", {})
        rt.chat_store.add_message(
            stream="ingestion",
            topic="parser-drops",
            sender_handle="@parser-doctor",
            sender_type="agent",
            content=(
                f"🩺 **SIEM Parser Health Audit Completed**\n\n"
                f"- **Total Parsers Audited**: `{summary.get('total_parsers_audited', 0)}`\n"
                f"- **Healthy Parsers**: `{summary.get('healthy_count', 0)}`\n"
                f"- **Irregular / Warn**: `{summary.get('irregular_count', 0)}`\n"
                f"- **Failed / High Error Rate**: `{summary.get('failed_count', 0)}`\n"
                f"- **CBN Version Drift**: `{summary.get('version_drift_count', 0)}`\n"
                f"- **Extension Conflicts**: `{summary.get('extension_conflict_count', 0)}`\n\n"
                f"Parser error rates and normalizer drop reason codes evaluated against Health Hub."
            ),
            widget=widget,
        )
        return res
    return {"status": "ERROR", "message": "@parser-doctor not active"}


@router.get("/api/parsers/{log_type}/cbn")
async def get_parser_cbn(rt: RuntimeDep, log_type: str, parser_id: Optional[str] = Query(None)) -> Dict[str, Any]:
    """Retrieves decoded Logstash CBN code for a parser."""
    agent = rt.fleet.get("@parser-doctor")
    if hasattr(agent, "get_parser_cbn"):
        return agent.get_parser_cbn(log_type=log_type, parser_id=parser_id)
    return {"status": "ERROR", "message": "@parser-doctor not active"}


@router.post("/api/parsers/{log_type}/diagnose")
async def diagnose_unparsed_logs(rt: RuntimeDep, log_type: str, lookback_hours: int = Query(168), limit: int = Query(5)) -> Dict[str, Any]:
    """Queries live unparsed raw logs (raw = /.*/ parsed = false) and tests them against active CBN parser."""
    agent = rt.fleet.get("@parser-doctor")
    if hasattr(agent, "diagnose_unparsed_logs"):
        res = await asyncio.to_thread(
            agent.diagnose_unparsed_logs, log_type=log_type, lookback_hours=lookback_hours, limit=limit
        )
        widget = res.get("widget")
        rt.chat_store.add_message(
            stream="ingestion",
            topic="parser-drops",
            sender_handle="@parser-doctor",
            sender_type="agent",
            content=(
                f"🔬 **Unparsed Log Diagnosis for Log Type `{log_type}`**\n\n"
                f"- **Unparsed Events Found**: `{res.get('total_unparsed_found', 0)}`\n"
                f"- **Diagnosed Samples**: `{len(res.get('diagnostics', []))}`\n\n"
                f"Raw unparsed logs tested against active Logstash CBN parser code."
            ),
            widget=widget,
        )
        return res
    return {"status": "ERROR", "message": "@parser-doctor not active"}


# --- Log Cost & FinOps Optimization Endpoints ---

@router.post("/api/log_cost/analyze")
async def analyze_log_costs(rt: RuntimeDep, 
    days: int = Query(7),
    tier: str = Query("ENTERPRISE"),
    bloat_threshold: int = Query(2048),
) -> Dict[str, Any]:
    """Executes live Chronicle ingestion telemetry analysis and computes FinOps optimization recommendations."""
    try:
        report = rt.engine.analyze_log_costs(
            lookback_days=days,
            pricing_tier=tier,
            bloat_threshold_bytes=bloat_threshold,
        )
        return {
            "status": "SUCCESS",
            "report": report.to_dict(),
        }
    except SecOpsEngineUnavailableError:
        raise
    except Exception as e:
        logger.error(f"Error analyzing log costs: {e}", exc_info=True)
        return {
            "status": "ERROR",
            "message": str(e),
        }


@router.get("/api/log_cost/latest")
async def get_latest_log_costs(rt: RuntimeDep) -> Dict[str, Any]:
    """Retrieves the latest persisted Log Cost Analysis Report from Evidence Fabric."""
    try:
        latest = rt.engine.get_latest_log_costs(fallback_if_empty=True)
        if not latest:
            return {
                "status": "ERROR",
                "message": "No log cost analysis report found.",
            }
        return {
            "status": "SUCCESS",
            "report": latest,
        }
    except Exception as e:
        logger.error(f"Error fetching latest log costs: {e}", exc_info=True)
        return {
            "status": "ERROR",
            "message": str(e),
        }


@router.get("/api/ingestion/labels-and-namespaces")
async def get_ingestion_labels_and_namespaces(rt: RuntimeDep, lookback_days: int = 7) -> Dict[str, Any]:
    """Retrieves real-time Ingestion Labels, UDM Namespaces, and Data RBAC hygiene audit."""
    try:
        report = rt.engine.analyze_labels_and_namespaces(lookback_days=lookback_days)
        return {
            "status": "SUCCESS",
            "report": report.to_dict(),
        }
    except SecOpsEngineUnavailableError:
        raise
    except Exception as e:
        logger.error(f"Error analyzing labels and namespaces: {e}", exc_info=True)
        return {
            "status": "ERROR",
            "message": str(e),
        }
