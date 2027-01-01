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
import os
import urllib.request  # noqa: F401 - kept for callers patching identity.urllib.request
from typing import Callable, Mapping, Optional

from secops_engine_sdk.adapters.caller_identity import CallerIdentityError
from secops_engine_sdk.adapters.caller_identity import adc_verified_email as _adc_verified_email

OPERATOR_ID_ENV_VAR = "SECOPS_OPERATOR_ID"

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
        return _adc_verified_email(timeout=timeout)
    except CallerIdentityError as exc:
        raise OperatorIdentityError(f"{exc} (or pass --operator)") from exc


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
