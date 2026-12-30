"""Web console authentication: API token, loopback trust, IAP JWT verification, operator identity."""

import hmac
import json
import logging
import os
import secrets
import threading
from typing import Any, Dict, Optional

from fastapi import HTTPException, Request


from secops_engine_sdk.agents.runtime import (
    DisconnectedSecOpsAdapter as _DisconnectedSecOpsAdapter,  # noqa: F401 - used by tests
    )

# One logger for the web console, so log records keep the historical name.
logger = logging.getLogger("secops_engine_sdk.clients.web.server")


API_TOKEN_ENV_VAR = "SECOPS_WEB_API_TOKEN"


OPERATOR_ID_ENV_VAR = "SECOPS_OPERATOR_ID"


TRUST_IAP_ENV_VAR = "SECOPS_TRUST_IAP_HEADERS"


TRUST_LOOPBACK_ENV_VAR = "SECOPS_TRUST_LOOPBACK"


SESSION_COOKIE_NAME = "secops_session"


LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


WEB_API_TOKEN = os.environ.get(API_TOKEN_ENV_VAR, "").strip() or secrets.token_urlsafe(32)


def _is_loopback_host_header(request: Request) -> bool:
    """Verifies the HTTP Host header names a loopback interface to block DNS rebinding."""
    raw_host = (request.headers.get("host") or "").strip().lower()
    if not raw_host:
        return False
    if raw_host.startswith("["):
        end = raw_host.find("]")
        if end == -1:
            return False
        hostname = raw_host[1:end]
        rest = raw_host[end + 1 :]
        if rest and not (rest.startswith(":") and rest[1:].isdigit()):
            return False
        return hostname in LOOPBACK_HOSTS
    if ":" in raw_host:
        hostname, port = raw_host.rsplit(":", 1)
        if not port.isdigit():
            return False
    else:
        hostname = raw_host
    return hostname in LOOPBACK_HOSTS


def validate_web_bind_host(host: str) -> None:
    """Refuses non-loopback binds unless an explicit SECOPS_WEB_API_TOKEN is configured."""
    clean_host = (host or "").strip().lower()
    if clean_host not in LOOPBACK_HOSTS and not os.environ.get(API_TOKEN_ENV_VAR, "").strip():
        raise RuntimeError(
            f"Refusing to bind web server to non-loopback host '{host}' without "
            f"{API_TOKEN_ENV_VAR} set in the environment."
        )


def _extract_header_token(request: Request) -> str:
    hdr = (request.headers.get("x-secops-token") or "").strip()
    if hdr:
        return hdr
    auth = (request.headers.get("authorization") or "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


def _is_authenticated_api_request(request: Request) -> bool:
    expected = os.environ.get(API_TOKEN_ENV_VAR, "").strip() or WEB_API_TOKEN
    supplied = _extract_header_token(request)
    if supplied and hmac.compare_digest(supplied, expected):
        return True
    if request.method in ("GET", "HEAD"):
        cookie_tok = (request.cookies.get(SESSION_COOKIE_NAME) or "").strip()
        if cookie_tok and hmac.compare_digest(cookie_tok, expected):
            return True
    return False


IAP_CERTS_URL = "https://www.gstatic.com/iap/verify/public_key"


IAP_ISSUER = "https://cloud.google.com/iap"


_IAP_CERTS_TTL_SECONDS = 3600.0


# Minimum gap between key fetches of any kind (expiry, unknown kid, or after a failure).
# Without it, forged tokens with random `kid` values would force a blocking fetch per request.
_IAP_CERTS_MIN_REFRESH_SECONDS = 60.0


_iap_certs_cache: Dict[str, Any] = {"certs": None, "fetched_at": 0.0, "last_attempt": float("-inf")}


_iap_certs_lock = threading.Lock()


def _get_iap_certs(force_refresh: bool = False) -> Dict[str, str]:
    """Returns Cloud IAP public keys (kid -> PEM), cached for an hour.

    Verification then runs locally, so normal requests make no outbound call. The
    cache is refreshed on expiry or when a token names an unknown key id (rotation),
    but never more than once per ``_IAP_CERTS_MIN_REFRESH_SECONDS``: inside that
    window the cached keys are returned and an unknown kid simply fails verification.
    """
    import time

    with _iap_certs_lock:
        now = time.monotonic()
        cached = _iap_certs_cache["certs"]
        fresh = now - _iap_certs_cache["fetched_at"] < _IAP_CERTS_TTL_SECONDS
        if cached and fresh and not force_refresh:
            return cached
        if now - _iap_certs_cache["last_attempt"] < _IAP_CERTS_MIN_REFRESH_SECONDS:
            if cached:
                return cached
            raise RuntimeError("IAP public keys unavailable; refresh is rate-limited after a recent attempt.")
        _iap_certs_cache["last_attempt"] = now
        from google.auth.transport.requests import Request as GoogleAuthRequest

        resp = GoogleAuthRequest()(url=IAP_CERTS_URL, method="GET", timeout=10)
        if resp.status != 200:
            raise RuntimeError(f"Fetching IAP public keys failed with HTTP {resp.status}.")
        certs = json.loads(resp.data.decode("utf-8"))
        if not isinstance(certs, dict) or not certs:
            raise RuntimeError("IAP public key response was empty or malformed.")
        _iap_certs_cache["certs"] = certs
        _iap_certs_cache["fetched_at"] = time.monotonic()
        return certs


def _iap_certs_need_fetch() -> bool:
    import time

    now = time.monotonic()
    if now - _iap_certs_cache["last_attempt"] < _IAP_CERTS_MIN_REFRESH_SECONDS:
        return False
    return not _iap_certs_cache["certs"] or (now - _iap_certs_cache["fetched_at"] >= _IAP_CERTS_TTL_SECONDS)


def _verify_iap_jwt_email(request: Request) -> Optional[str]:
    """Verifies a signed Cloud IAP JWT assertion when SECOPS_TRUST_IAP_HEADERS=1."""
    iap_jwt = (request.headers.get("x-goog-iap-jwt-assertion") or "").strip()
    iap_audience = os.environ.get("SECOPS_IAP_AUDIENCE", "").strip()
    if not iap_jwt or not iap_audience:
        raise HTTPException(
            status_code=401,
            detail="SECOPS_TRUST_IAP_HEADERS requires SECOPS_IAP_AUDIENCE and a signed x-goog-iap-jwt-assertion header.",
        )
    try:
        from google.auth import jwt as google_jwt

        header = google_jwt.decode_header(iap_jwt)
        certs = _get_iap_certs()
        if header.get("kid") not in certs:
            certs = _get_iap_certs(force_refresh=True)
        claims = google_jwt.decode(iap_jwt, certs=certs, audience=iap_audience, clock_skew_in_seconds=30)
        if claims.get("iss") != IAP_ISSUER:
            raise ValueError(f"unexpected issuer {claims.get('iss')!r}")
        email = str(claims.get("email") or "").strip()
        if not email:
            raise ValueError("IAP JWT missing 'email' claim.")
        return email
    except Exception as exc:
        # Log the reason; do not echo verifier internals to the client.
        logger.warning("Rejected IAP JWT assertion: %s", exc)
        raise HTTPException(status_code=401, detail="Invalid IAP JWT assertion.")


def _resolve_session_operator(request: Request) -> str:
    """Derives the human approver identity from authenticated server/session context."""
    trust_iap = os.environ.get(TRUST_IAP_ENV_VAR, "").strip().lower() in ("1", "true", "yes")
    if trust_iap:
        iap_user = _verify_iap_jwt_email(request)
        if iap_user:
            if ":" in iap_user:
                iap_user = iap_user.split(":", 1)[1].strip()
            if iap_user.startswith("@"):
                raise HTTPException(
                    status_code=403,
                    detail={"code": "HUMAN_REQUIRED", "message": "Agent handles cannot act as session operator."},
                )
            return iap_user
    env_op = os.environ.get(OPERATOR_ID_ENV_VAR, "").strip()
    if env_op:
        if env_op.startswith("@"):
            raise HTTPException(
                status_code=403,
                detail={"code": "HUMAN_REQUIRED", "message": "Agent handles cannot act as session operator."},
            )
        return env_op
    return "secops-operator"
