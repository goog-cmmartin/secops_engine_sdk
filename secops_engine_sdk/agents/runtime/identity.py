"""Operator identity for CLI governance commands (approve, reject, abandon, mark-applied).

Resolution order:

1. ``--operator <id>``: asserted by the caller.
2. ``SECOPS_OPERATOR_ID``: asserted by the environment.
3. The email of the Application Default Credentials principal, verified by
   Google's tokeninfo endpoint (``email_verified``). Works for user ADC
   (``gcloud auth application-default login``) and service-account ADC.

There is no default identity: if nothing resolves, the command refuses. Agent
handles (``@name``) are always refused, so an agent can never act as a human.
"""

from dataclasses import dataclass
import json
import os
from typing import Callable, Mapping, Optional
import urllib.error
import urllib.parse
import urllib.request

OPERATOR_ID_ENV_VAR = "SECOPS_OPERATOR_ID"
TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo"
_ADC_SCOPES = ("https://www.googleapis.com/auth/cloud-platform",)

SOURCE_LABELS = {
    "flag": "asserted via --operator",
    "env": f"asserted via {OPERATOR_ID_ENV_VAR}",
    "adc": "verified via ADC",
}


class OperatorIdentityError(Exception):
    """No usable operator identity (missing, an agent handle, or ADC not verifiable)."""


@dataclass(frozen=True)
class OperatorIdentity:
    operator_id: str
    source: str  # "flag" | "env" | "adc"

    @property
    def label(self) -> str:
        return SOURCE_LABELS[self.source]


def _validate(candidate: str, source: str) -> str:
    value = candidate.strip()
    if value.startswith("@"):
        raise OperatorIdentityError(
            f"Agent handles cannot act as the operator ({value!r} from {SOURCE_LABELS[source]})."
        )
    if len(value) > 254 or any(ch.isspace() or not ch.isprintable() for ch in value):
        raise OperatorIdentityError(f"Invalid operator identity from {SOURCE_LABELS[source]}.")
    return value


def adc_verified_email(timeout: float = 10.0) -> str:
    """Email of the ADC principal, verified by Google's tokeninfo endpoint."""
    try:
        import google.auth
        import google.auth.transport.requests
    except ImportError as exc:  # pragma: no cover - google-auth is a core dependency
        raise OperatorIdentityError("google-auth is not installed; cannot read ADC.") from exc
    try:
        creds, _project = google.auth.default(scopes=list(_ADC_SCOPES))
        creds.refresh(google.auth.transport.requests.Request())
    except Exception as exc:  # noqa: BLE001 - any ADC failure means "not verifiable"
        raise OperatorIdentityError(f"Application Default Credentials unavailable: {exc}") from exc
    body = urllib.parse.urlencode({"access_token": creds.token}).encode()
    request = urllib.request.Request(TOKENINFO_URL, data=body, method="POST")
    try:
        # Fixed https Google endpoint; the token is sent in the POST body, not the URL.
        with urllib.request.urlopen(request, timeout=timeout) as resp:  # nosec B310
            info = json.load(resp)
    except (urllib.error.URLError, ValueError) as exc:
        raise OperatorIdentityError(f"Could not verify the ADC identity with Google: {exc}") from exc
    email = (info.get("email") or "").strip()
    if not email or str(info.get("email_verified")).lower() != "true":
        raise OperatorIdentityError(
            "The ADC token carries no verified email (re-run `gcloud auth application-default login`, "
            "or pass --operator)."
        )
    return email


def resolve_cli_operator(
    explicit: Optional[str] = None,
    environ: Optional[Mapping[str, str]] = None,
    adc_lookup: Optional[Callable[[], str]] = None,
) -> OperatorIdentity:
    """Resolves the human operator for a CLI governance command (see module docstring)."""
    env = os.environ if environ is None else environ
    if explicit is not None and explicit.strip():
        return OperatorIdentity(_validate(explicit, "flag"), "flag")
    env_value = env.get(OPERATOR_ID_ENV_VAR, "")
    if env_value.strip():
        return OperatorIdentity(_validate(env_value, "env"), "env")
    try:
        email = (adc_lookup or adc_verified_email)()
    except OperatorIdentityError as exc:
        raise OperatorIdentityError(
            f"No operator identity: pass --operator, set {OPERATOR_ID_ENV_VAR}, or sign in with "
            f"`gcloud auth application-default login`. ({exc})"
        ) from exc
    return OperatorIdentity(_validate(email, "adc"), "adc")
