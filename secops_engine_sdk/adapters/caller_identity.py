"""Caller identity: the verified email of the Application Default Credentials principal.

Lives in the adapter layer so the engine (SOAR user resolution, threat hunts) and the
agent runtime (CLI operator identity) share one implementation. Works for user ADC
(``gcloud auth application-default login``) and service-account ADC. The email is verified
by Google's tokeninfo endpoint (``email_verified``); there is no unverified fallback.
"""

import json
import time
import urllib.error
import urllib.parse
import urllib.request

TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo"
TOKENINFO_ATTEMPTS = 2  # one retry on a server error or dropped connection
TOKENINFO_RETRY_S = 1.0
_ADC_SCOPES = ("https://www.googleapis.com/auth/cloud-platform",)


class CallerIdentityError(Exception):
    """The ADC principal's email could not be read or verified."""


def adc_verified_email(timeout: float = 10.0) -> str:
    """Email of the ADC principal, verified by Google's tokeninfo endpoint."""
    try:
        import google.auth
        import google.auth.transport.requests
    except ImportError as exc:  # pragma: no cover - google-auth is a core dependency
        raise CallerIdentityError("google-auth is not installed; cannot read ADC.") from exc
    try:
        creds, _project = google.auth.default(scopes=list(_ADC_SCOPES))
        creds.refresh(google.auth.transport.requests.Request())
    except Exception as exc:  # noqa: BLE001 - any ADC failure means "not verifiable"
        raise CallerIdentityError(f"Application Default Credentials unavailable: {exc}") from exc
    body = urllib.parse.urlencode({"access_token": creds.token}).encode()
    info: dict = {}
    for attempt in range(TOKENINFO_ATTEMPTS):
        request = urllib.request.Request(TOKENINFO_URL, data=body, method="POST")
        try:
            # Fixed https Google endpoint; the token is sent in the POST body, not the URL.
            with urllib.request.urlopen(request, timeout=timeout) as resp:  # nosec B310
                info = json.load(resp)
            break
        except urllib.error.HTTPError as exc:
            # 4xx (an invalid or expired token) is final; retry once on a server error.
            if exc.code < 500 or attempt + 1 == TOKENINFO_ATTEMPTS:
                raise CallerIdentityError(f"Could not verify the ADC identity with Google: {exc}") from exc
        except (urllib.error.URLError, ConnectionError, TimeoutError) as exc:
            if attempt + 1 == TOKENINFO_ATTEMPTS:
                raise CallerIdentityError(f"Could not verify the ADC identity with Google: {exc}") from exc
        except ValueError as exc:
            raise CallerIdentityError(f"Could not verify the ADC identity with Google: {exc}") from exc
        time.sleep(TOKENINFO_RETRY_S)
    email = (info.get("email") or "").strip()
    if not email or str(info.get("email_verified")).lower() != "true":
        raise CallerIdentityError(
            "The ADC token carries no verified email (re-run `gcloud auth application-default login`)."
        )
    return email
