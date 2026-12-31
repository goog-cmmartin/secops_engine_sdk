"""Redaction of credentials before data leaves the SDK for agents or display.

``sanitize_data`` redacts well-known credential keys and bearer/OAuth tokens in text.
``redact_secret_params`` masks credential-looking entries in action parameter maps
(for example a password the Remediation Agent generated for a user reset).
``redact_for_agent`` combines both and is applied to every agent tool result.
"""

import re
from typing import Any, Dict, List, Union

SENSITIVE_KEYS = {
    "authorization",
    "cookie",
    "set-cookie",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "bearer",
    "token",
    "client_secret",
    "password",
    "passwd",
    "secret",
}

# Matched against the end of the normalised name, so "change Password At Next Login" stays visible.
SECRET_PARAM_SUFFIXES = (
    "password", "passwd", "secret", "token", "apikey", "privatekey", "credential", "credentials",
)
MASK = "[MASKED]"


def sanitize_data(data: Any) -> Any:
    """Recursively sanitizes dictionaries, lists, and strings of sensitive credentials."""
    if isinstance(data, dict):
        sanitized = {}
        for k, v in data.items():
            if k.lower() in SENSITIVE_KEYS:
                sanitized[k] = "[REDACTED_SECRET]"
            else:
                sanitized[k] = sanitize_data(v)
        return sanitized
    elif isinstance(data, list):
        return [sanitize_data(item) for item in data]
    elif isinstance(data, str):
        # Redact Bearer tokens in text
        data = re.sub(r"Bearer\s+[a-zA-Z0-9_\-\.]+", "Bearer [REDACTED_TOKEN]", data, flags=re.IGNORECASE)
        data = re.sub(r"ya29\.[a-zA-Z0-9_\-]+", "[REDACTED_OAUTH_TOKEN]", data)
        return data
    return data


def is_secret_param_name(name: Any) -> bool:
    """True when a parameter name looks like a credential (suffix match on the normalised name)."""
    norm = str(name).lower().replace(" ", "").replace("_", "").replace("-", "")
    return norm.endswith(SECRET_PARAM_SUFFIXES)


def redact_secret_params(params: Any) -> Any:
    """Masks values of credential-looking parameters; other values and non-dicts pass through."""
    if not isinstance(params, dict):
        return params
    return {k: MASK if is_secret_param_name(k) and v not in (None, "") else v for k, v in params.items()}


def _redact_parameters_maps(data: Any) -> Any:
    if isinstance(data, dict):
        out = {}
        for k, v in data.items():
            if str(k).lower() == "parameters" and isinstance(v, dict):
                out[k] = redact_secret_params({pk: _redact_parameters_maps(pv) for pk, pv in v.items()})
            else:
                out[k] = _redact_parameters_maps(v)
        return out
    if isinstance(data, list):
        return [_redact_parameters_maps(x) for x in data]
    return data


def redact_for_agent(data: Any) -> Any:
    """Redacts credentials from a JSON-safe tool result before an LLM sees it.

    Applies ``sanitize_data`` (credential keys, bearer/OAuth tokens in text) and masks
    credential-looking entries in every ``parameters`` map, such as Remediation Agent
    action parameters that carry a generated password.
    """
    return sanitize_data(_redact_parameters_maps(data))
