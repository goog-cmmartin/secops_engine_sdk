"""FastAPI Backend Server for the SecOps Multi-Agent Fleet Web Chat.

Exposes:
- REST API for Streams, Topics, Messages, Agents, and Gas Town Proposals.
- Server-Sent Events (SSE) for live stream/topic timeline broadcasts.
- Static file serving for the Zulip-inspired Slack-like Single Page App.
"""

import asyncio
import logging
import os
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse


from secops_engine_sdk._resources import package_path
from secops_engine_sdk.agents.runtime import (
    DisconnectedSecOpsAdapter as _DisconnectedSecOpsAdapter,  # noqa: F401 - used by tests
    SecOpsEngineUnavailableError,
    SecOpsRuntime,
)
from secops_engine_sdk.state import state_root
from secops_engine_sdk.clients.web.auth import (
    TRUST_IAP_ENV_VAR,
    _get_iap_certs,
    _iap_certs_need_fetch,
    _is_authenticated_api_request,
    _resolve_session_operator,
    validate_web_bind_host,
)
from secops_engine_sdk.clients.web.routes import agents
from secops_engine_sdk.clients.web.routes import chat
from secops_engine_sdk.clients.web.routes import detections
from secops_engine_sdk.clients.web.routes import gastown
from secops_engine_sdk.clients.web.routes import identity
from secops_engine_sdk.clients.web.routes import ingestion
from secops_engine_sdk.clients.web.routes import knowledge
from secops_engine_sdk.clients.web.routes import pages
from secops_engine_sdk.clients.web.routes import proposals
from secops_engine_sdk.clients.web.routes import soar
from secops_engine_sdk.clients.web.routes import soc

logger = logging.getLogger(__name__)


# Runtime state (chat history, evidence, work queue, knowledge store) lives under the
# shared state root (SECOPS_STATE_ROOT, default ~/.secops/state); tests point it at a
# temp dir so they never write into the operator's live chat history.
STATE_ROOT = state_root()


STATIC_DIR = package_path("clients", "web", "static")


# The engine, stores, fleet, dispatcher, scheduler and lifecycle are built once by the
# shared agent runtime. The module-level names below are the same objects, kept so
# routes (and tests that patch them) keep working unchanged.
runtime = SecOpsRuntime.build(state_root=STATE_ROOT)


runtime.prepare()


app = FastAPI(
    title="Google SecOps Multi-Agent Fleet Chat",
    description="Zulip/Slack-inspired interface for autonomous SecOps agents and Gas Town change proposals.",
    version="1.0.0",
)

app.state.runtime = runtime

# Routers, in the order their routes were originally registered.
ROUTERS = [
    chat.router,
    agents.router,
    proposals.router,
    gastown.router,
    soc.router,
    identity.router,
    detections.router,
    ingestion.router,
    soar.router,
    knowledge.router,
    pages.router,
]
for _router in ROUTERS:
    app.include_router(_router)


@app.exception_handler(SecOpsEngineUnavailableError)
async def handle_engine_unavailable(request: Request, exc: SecOpsEngineUnavailableError) -> JSONResponse:
    return JSONResponse(
        status_code=503,
        content={"status": "UNAVAILABLE", "detail": str(exc)},
    )


@app.middleware("http")
async def enforce_api_auth_and_headers(request: Request, call_next: Any) -> Any:
    path = request.url.path
    if path.startswith("/api/"):
        if not _is_authenticated_api_request(request):
            return JSONResponse(
                status_code=401,
                content={"detail": "Missing or invalid X-SecOps-Token / Bearer token."},
                headers={"WWW-Authenticate": "Bearer"},
            )
        try:
            trust_iap = os.environ.get(TRUST_IAP_ENV_VAR, "").strip().lower() in ("1", "true", "yes")
            if trust_iap and _iap_certs_need_fetch():
                # Only the (hourly) key fetch does network I/O; do it off the event loop.
                # A failure here is logged and surfaces as a 401 from the verification below.
                try:
                    await asyncio.to_thread(_get_iap_certs)
                except Exception as fetch_err:
                    logger.warning("IAP public key prefetch failed: %s", fetch_err)
            request.state.operator_id = _resolve_session_operator(request)
        except HTTPException as exc:
            return JSONResponse(
                status_code=exc.status_code,
                content={"detail": exc.detail},
            )
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data:; connect-src 'self'; "
        "object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
    )
    if path.startswith("/static/") or path == "/":
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    return response


@app.on_event("startup")
async def startup_event() -> None:
    runtime.start()


@app.on_event("shutdown")
async def shutdown_event() -> None:
    runtime.stop()


# Mount static assets
if STATIC_DIR.is_dir():
    from fastapi.staticfiles import StaticFiles
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


if __name__ == "__main__":
    import uvicorn

    bind_host = os.environ.get("SECOPS_WEB_HOST", "127.0.0.1").strip() or "127.0.0.1"
    bind_port = int(os.environ.get("SECOPS_WEB_PORT", "8080"))
    validate_web_bind_host(bind_host)
    uvicorn.run("secops_engine_sdk.clients.web.server:app", host=bind_host, port=bind_port, log_level="info")
