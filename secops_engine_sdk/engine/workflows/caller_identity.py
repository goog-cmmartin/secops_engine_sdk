"""Caller identity: the verified ADC email mapped to the caller's SOAR user.

``legacySoarUsers`` holds one record per SOAR user; the record's ``displayName`` is the user
GUID that case assignment and threat hunts expect (the numeric ID in ``name`` is not).
Verified on gus-sdl 2027-01-01: ``filter=email="<email>"`` returns the single record.
"""

import re
from typing import Any, Callable, Dict, List, Optional

from secops_engine_sdk.adapters.caller_identity import CallerIdentityError, adc_verified_email
from secops_engine_sdk.engine.domain.threat_hunt import CallerIdentity

_GUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_EMAIL_RE = re.compile(r"^[^@\s\"'\\]+@[^@\s\"'\\]+$")


class CallerIdentityWorkflow:
    def __init__(self, adapter: Any, email_lookup: Optional[Callable[[], str]] = None):
        self.adapter = adapter
        self.email_lookup = email_lookup or adc_verified_email
        self._cache: Dict[str, CallerIdentity] = {}

    def caller(self) -> CallerIdentity:
        """The ADC principal as a SOAR user. Raises if the email or the SOAR user cannot be found."""
        try:
            email = self.email_lookup()
        except CallerIdentityError as exc:
            raise ValueError(f"Cannot identify the caller: {exc} Pass the SOAR user explicitly.") from exc
        return self._lookup("email", email, source="adc")

    def soar_user(self, ref: Optional[str] = None) -> CallerIdentity:
        """A SOAR user by email or GUID; the caller when ``ref`` is empty."""
        if not ref or not str(ref).strip():
            return self.caller()
        value = str(ref).strip()
        if _GUID_RE.match(value):
            return self._lookup("displayName", value, source="explicit")
        if _EMAIL_RE.match(value):
            return self._lookup("email", value, source="explicit")
        raise ValueError(f"{ref!r} is not an email address or a SOAR user GUID.")

    def _lookup(self, field: str, value: str, source: str) -> CallerIdentity:
        key = f"{field}:{value.lower()}"
        if key in self._cache:
            return self._cache[key]
        res = self.adapter.list_soar_users(filter=f'{field} = "{value}"', page_size=5)
        users: List[Dict[str, Any]] = [u for u in (res.get("legacySoarUsers") or []) if isinstance(u, dict)]
        exact = [u for u in users if str(u.get(field) or "").strip().lower() == value.lower()]
        if not exact:
            who = "The caller" if source == "adc" else "The user"
            raise ValueError(
                f"{who} ({value}) has no SOAR user in this tenant; pass a SOAR user explicitly (email or GUID).")
        if len(exact) > 1:
            raise ValueError(f"{len(exact)} SOAR users match {field} {value!r}; pass the GUID.")
        u = exact[0]
        guid = str(u.get("displayName") or "")
        if not _GUID_RE.match(guid):
            raise RuntimeError(f"SOAR user record for {value!r} has no GUID in displayName ({guid!r}).")
        ident = CallerIdentity(
            email=str(u.get("email") or (value if field == "email" else "")),
            soar_user_id=guid,
            soar_user_resource=str(u.get("name") or ""),
            full_name=str(u.get("userFullName") or " ".join(x for x in (u.get("firstName"), u.get("lastName")) if x)),
            soc_roles=list(u.get("socRoles") or []),
            all_environments=u.get("hasAllEnvironmentsAccess"),
            source=source,
        )
        self._cache[key] = ident
        return ident
