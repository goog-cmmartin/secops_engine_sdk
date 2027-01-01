"""Identity groups resolved from SOAR involved entities (see concept.entity_identity_resolution)."""

from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class IdentityGroup:
    """One real-world identity (a person, host, IP, resource, file, ...) behind one or more
    SOAR entities.

    ``aliases`` maps alias type to values, for example ``userid``, ``email``,
    ``windows_sid``, ``employee_id``, ``product_object_id``, ``display_name``, ``phone``
    for users and ``hostname``, ``asset_id``, ``mac``, ``ip`` for hosts. Values are as
    observed (case preserved); matching is case-insensitive. ``resolved_by`` is ``ecg``
    when the Entity Context Graph confirmed the identity, ``exact`` when only exact or
    structural rules grouped it, and ``heuristic`` when the fallback string rules did.
    """

    kind: str
    canonical: str
    aliases: Dict[str, List[str]] = field(default_factory=dict)
    soar_entities: List[str] = field(default_factory=list)
    resolved_by: str = "exact"
    log_types: List[str] = field(default_factory=list)
    namespaces: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        """Human-readable name: userid or email for users, hostname for hosts, else canonical."""
        order = {"user": ("userid", "email"), "host": ("hostname", "asset_id")}.get(self.kind, ())
        for t in order:
            if self.aliases.get(t):
                return self.aliases[t][0].lower()
        return self.canonical

    def values(self, *alias_types: str) -> List[str]:
        """Alias values of the given types (all types when none are given), de-duplicated."""
        out: List[str] = []
        seen = set()
        for t, vals in self.aliases.items():
            if alias_types and t not in alias_types:
                continue
            for v in vals:
                if v.lower() not in seen:
                    seen.add(v.lower())
                    out.append(v)
        return out


@dataclass
class IdentityResolution:
    """Identity groups for a case, plus what was skipped and what the lookups cost."""

    case_id: Optional[str]
    groups: List[IdentityGroup] = field(default_factory=list)
    # SOAR entity identifier -> reason it was not grouped (noisy, local account, not pivotable, ...).
    skipped: Dict[str, str] = field(default_factory=dict)
    # Groups not looked up in the ECG because of the group cap (quota guard).
    over_limit: List[str] = field(default_factory=list)
    window_start: Optional[str] = None
    window_end: Optional[str] = None
    ecg_lookups: int = 0
    # "<lookup>" -> error text. A failed lookup leaves the group as resolved_by exact/heuristic.
    lookup_errors: Dict[str, str] = field(default_factory=dict)
    duration_s: float = 0.0

    def groups_of(self, kind: str) -> List[IdentityGroup]:
        return [g for g in self.groups if g.kind == kind]
