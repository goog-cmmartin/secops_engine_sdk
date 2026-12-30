"""Web console API: HTML pages: the single-page console and the knowledge graph view."""

import asyncio
import html
import os
import secrets

from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse


from secops_engine_sdk.agents.runtime import (
    DisconnectedSecOpsAdapter as _DisconnectedSecOpsAdapter,  # noqa: F401 - used by tests
    )
from fastapi import APIRouter
from secops_engine_sdk._resources import package_path
from secops_engine_sdk.clients.web.deps import RuntimeDep
from secops_engine_sdk.clients.web.auth import (
    API_TOKEN_ENV_VAR,
    LOOPBACK_HOSTS,
    SESSION_COOKIE_NAME,
    TRUST_LOOPBACK_ENV_VAR,
    WEB_API_TOKEN,
    _is_authenticated_api_request,
    _is_loopback_host_header,
)

router = APIRouter()

STATIC_DIR = package_path("clients", "web", "static")


# --- Static Files & Root View ---


@router.get("/")
async def root_view(request: Request) -> HTMLResponse:
    """Serves the Single Page App interface."""
    index_file = STATIC_DIR / "index.html"
    if not index_file.is_file():
        raise HTTPException(status_code=404, detail="Web UI assets not built yet.")
    raw_html = index_file.read_text(encoding="utf-8")
    csp_nonce = secrets.token_urlsafe(16)
    raw_html = raw_html.replace("<script>", f'<script nonce="{csp_nonce}">', 1)
    active_token = os.environ.get(API_TOKEN_ENV_VAR, "").strip() or WEB_API_TOKEN
    client_host = (request.client.host if request.client else "").strip().lower()
    trust_loopback = os.environ.get(TRUST_LOOPBACK_ENV_VAR, "1").strip().lower() not in ("0", "false", "no")
    loopback_verified = (
        trust_loopback
        and client_host in LOOPBACK_HOSTS
        and _is_loopback_host_header(request)
    )
    inject_token = loopback_verified or _is_authenticated_api_request(request)
    if inject_token:
        meta_tag = f'  <meta name="secops-api-token" content="{html.escape(active_token, quote=True)}">\n'
        raw_html = raw_html.replace("<head>\n", f"<head>\n{meta_tag}", 1)
    resp = HTMLResponse(raw_html)
    resp.headers["Content-Security-Policy"] = (
        f"default-src 'self'; script-src 'self' 'nonce-{csp_nonce}'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data:; "
        "connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    )
    if inject_token:
        resp.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=active_token,
            httponly=True,
            samesite="strict",
            path="/api",
        )
    return resp


@router.get("/knowledge/viz.html")
async def knowledge_viz_view(rt: RuntimeDep) -> HTMLResponse:
    """Serves the OKF Knowledge Graph visualizer, rebuilt whenever knowledge/*.md changes."""
    html_content = await asyncio.to_thread(rt.knowledge_graph_cache.html)
    return HTMLResponse(html_content, headers={"Cache-Control": "no-cache"})
