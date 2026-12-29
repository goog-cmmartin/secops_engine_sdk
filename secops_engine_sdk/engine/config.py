"""Google SecOps SDK & Engine Configuration Module.

Provides centralized, prioritized configuration resolution:
1. Explicit constructor arguments
2. Environment variables (e.g. SECOPS_CUSTOMER_ID, GCP_PROJECT_ID)
3. Local `.env` file key-value definitions

Fails loudly with `SecOpsConfigurationError` if required tenant identity parameters are absent.
"""

from dataclasses import dataclass
import logging
import os
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


class SecOpsConfigurationError(Exception):
    """Raised when required Google SecOps tenant or project configuration is missing."""
    pass


def _strip_env_value(raw_val: str) -> str:
    """Strips surrounding quotes or unquoted inline comments from a .env value."""
    val = raw_val.strip()
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"')) or (
        val.startswith("'") and val.endswith("'")
    ):
        return val[1:-1]
    # Strip unquoted inline comment (preceded by whitespace)
    for idx, ch in enumerate(val):
        if ch == "#" and (idx == 0 or val[idx - 1].isspace()):
            val = val[:idx].rstrip()
            break
    return val


# Keys that must come from the real process environment, never from a `.env`
# file. A `.env` in the working directory is attacker-plantable, so it must not
# be able to disable the API host check (redirecting the bearer token), change
# how the web server authenticates operators, or move the ledger/state roots.
_DOTENV_FORBIDDEN_KEYS = frozenset({
    "SECOPS_ALLOW_UNSAFE_API_BASE",
    "SECOPS_TRUST_IAP_HEADERS",
    "SECOPS_IAP_AUDIENCE",
    "SECOPS_TRUST_LOOPBACK",
    "SECOPS_OPERATOR_ID",
    "SECOPS_WEB_API_TOKEN",
    "SECOPS_STATE_ROOT",
    "SECOPS_LEDGER_ROOT",
})


def _load_env_file(env_path: Optional[Path] = None) -> None:
    """Lightweight .env file parser that populates os.environ without external dependencies."""
    if env_path is None:
        if os.environ.get("SECOPS_IGNORE_DOTENV") == "1":
            return
        # Check current working directory and parent directories
        candidate = Path.cwd() / ".env"
        if not candidate.is_file():
            # Check directory of this module
            # Fallback: .env at the repository (checkout) root.
            candidate = Path(__file__).resolve().parents[2] / ".env"
        env_path = candidate

    if not env_path.is_file():
        return

    try:
        with open(env_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                if line.startswith("export "):
                    line = line[len("export "):].strip()
                key, val = line.split("=", 1)
                key = key.strip()
                if not key:
                    continue
                val = _strip_env_value(val)
                if key in _DOTENV_FORBIDDEN_KEYS:
                    logger.warning(
                        "Ignoring %s from .env file %s; it may only be set in the process environment.",
                        key,
                        env_path,
                    )
                    continue
                # Do not overwrite already exported environment variables
                if key not in os.environ:
                    os.environ[key] = val
    except OSError as e:
        logger.warning("Failed to read .env configuration file at %s: %s", env_path, e)


DEFAULT_INVENTORY_BASE_URL = "http://localhost:8000"


def resolve_inventory_base_url(explicit_url: Optional[str] = None) -> str:
    """Resolves and validates the SecOps Inventory base URL from configuration."""
    import urllib.parse

    raw = (
        explicit_url
        or os.environ.get("SECOPS_INVENTORY_BASE_URL")
        or DEFAULT_INVENTORY_BASE_URL
    ).strip().rstrip("/")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise SecOpsConfigurationError(
            f"Invalid SECOPS_INVENTORY_BASE_URL '{raw}'; expected http(s)://host[:port]."
        )
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise SecOpsConfigurationError(
            f"Invalid SECOPS_INVENTORY_BASE_URL '{raw}'; credentials, query strings, and fragments are not permitted."
        )
    return raw


_LOCATION_RE_PATTERN = r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
# Chronicle API hosts: global `chronicle.googleapis.com` or a regional
# `<location>-chronicle.googleapis.com` (e.g. us-, europe-west2-).
_CHRONICLE_HOST_RE_PATTERN = r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?-)?chronicle\.googleapis\.com$"
ALLOW_UNSAFE_API_BASE_ENV_VAR = "SECOPS_ALLOW_UNSAFE_API_BASE"


def validate_secops_api_base(api_base: str) -> str:
    """Validates that a SecOps API base URL uses HTTPS and targets a Chronicle API host.

    Prevents bearer tokens from being exfiltrated via untrusted SECOPS_API_BASE
    or SECOPS_REGION environment / .env overrides. Only `chronicle.googleapis.com`
    and `<location>-chronicle.googleapis.com` are accepted, with no path. The
    opt-out SECOPS_ALLOW_UNSAFE_API_BASE=1 (for controlled local proxy testing) is
    honored only from the real process environment; `.env` files cannot set it.
    """
    import re
    import urllib.parse

    clean = (api_base or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(clean)
    allow_unsafe = os.environ.get(ALLOW_UNSAFE_API_BASE_ENV_VAR, "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise SecOpsConfigurationError(
            f"Invalid SECOPS_API_BASE '{api_base}'; credentials, query strings, and fragments are forbidden."
        )
    if not parsed.hostname:
        raise SecOpsConfigurationError(
            f"Invalid SECOPS_API_BASE '{api_base}'; hostname is required."
        )
    if not allow_unsafe:
        if parsed.scheme != "https":
            raise SecOpsConfigurationError(
                f"Invalid SECOPS_API_BASE '{api_base}'; scheme must be 'https://' "
                f"(set {ALLOW_UNSAFE_API_BASE_ENV_VAR}=1 only for local test proxies)."
            )
        host = parsed.hostname.lower()
        if not re.match(_CHRONICLE_HOST_RE_PATTERN, host) or parsed.port not in (None, 443):
            raise SecOpsConfigurationError(
                f"Untrusted SECOPS_API_BASE host '{host}'; must be 'chronicle.googleapis.com' or "
                f"'<location>-chronicle.googleapis.com' "
                f"(set {ALLOW_UNSAFE_API_BASE_ENV_VAR}=1 in the process environment only for local test proxies)."
            )
        if parsed.path not in ("", "/"):
            raise SecOpsConfigurationError(
                f"Invalid SECOPS_API_BASE '{api_base}'; a path is not permitted (API paths are added per request)."
            )
    elif parsed.scheme not in ("http", "https"):
        raise SecOpsConfigurationError(
            f"Invalid SECOPS_API_BASE '{api_base}'; scheme must be http or https."
        )
    return clean


@dataclass
class SecOpsConfig:
    """Holds authenticated Google SecOps tenant identity and runtime endpoints."""

    project_id: str
    customer_id: str
    project_number: str
    location: str = "us"
    api_base: Optional[str] = None

    def __post_init__(self):
        import re

        self.location = (self.location or "us").strip()
        if not re.match(_LOCATION_RE_PATTERN, self.location):
            raise SecOpsConfigurationError(
                f"Invalid SecOps location '{self.location}'; expected lowercase region slug (e.g. 'us', 'europe-west2')."
            )
        if not self.api_base:
            self.api_base = f"https://{self.location}-chronicle.googleapis.com"
        self.api_base = validate_secops_api_base(self.api_base)


def load_config(
    project_id: Optional[str] = None,
    customer_id: Optional[str] = None,
    project_number: Optional[str] = None,
    location: Optional[str] = None,
    api_base: Optional[str] = None,
    env_file: Optional[Path] = None,
) -> SecOpsConfig:
    """Resolves SecOpsConfig from arguments, environment variables, or .env file."""
    _load_env_file(env_file)

    resolved_project_id = (
        project_id
        or os.environ.get("GCP_PROJECT_ID")
        or os.environ.get("GOOGLE_CLOUD_PROJECT")
    )
    resolved_customer_id = (
        customer_id
        or os.environ.get("SECOPS_CUSTOMER_ID")
    )
    resolved_project_number = (
        project_number
        or os.environ.get("SECOPS_PROJECT_NUMBER")
        or resolved_project_id
        or ""
    )
    resolved_location = (
        location
        or os.environ.get("SECOPS_REGION")
        or "us"
    )
    resolved_api_base = (
        api_base
        or os.environ.get("SECOPS_API_BASE")
        or f"https://{resolved_location}-chronicle.googleapis.com"
    )

    missing = []
    if not resolved_project_id:
        missing.append("GCP_PROJECT_ID / GOOGLE_CLOUD_PROJECT")
    if not resolved_customer_id:
        missing.append("SECOPS_CUSTOMER_ID")

    if missing:
        raise SecOpsConfigurationError(
            f"Missing required Google SecOps configuration: {', '.join(missing)}. "
            "Please provide them as arguments, set the corresponding environment variables, "
            "or define them in a local .env file (see .env.example)."
        )

    return SecOpsConfig(
        project_id=resolved_project_id,
        customer_id=resolved_customer_id,
        project_number=resolved_project_number,
        location=resolved_location,
        api_base=resolved_api_base,
    )
