"""Entity identity resolution: group SOAR involved entities into real-world identities.

SOAR involved entities are per-alert ontology mappings, not identities: one person can
appear as a display name, a userid and an email; one host as a short name in two cases.
This workflow follows ``concept.entity_identity_resolution``:

1. Classify each entity and drop what cannot or should not be pivoted (noisy values,
   shared local accounts, CVEs, generic entities, ...), with a reason.
2. Seed groups with exact and structural rules only (case-insensitive equality, host short
   name = FQDN first label, cloud resource path without the service prefix).
3. Ask the Entity Context Graph (ECG), which already merges identities across context
   sources: ``summarizeEntity`` and an entity graph search for users (coverage first),
   an entity graph search for hosts. Groups that share any returned alias are merged.
4. Fall back to string rules (email local part = userid) only for groups the ECG did not
   confirm, marked ``resolved_by="heuristic"``.
5. Pick the canonical key with SecOps' alias priority (users: Windows SID > email >
   userid > employee ID > product object ID; assets: asset_id > hostname > MAC).

Quota: graph searches long-poll the UDM search API, so at most ``GRAPH_WORKERS`` run at
once; ``summarizeEntity`` calls are capped at ``SUMMARY_WORKERS``; at most ``MAX_GROUPS``
groups are looked up and the rest are reported in ``over_limit``. HTTP 429s are retried
with backoff by the transport.
"""

from __future__ import annotations

import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from secops_engine_sdk.engine.domain import LifecycleState, SearchRequest
from secops_engine_sdk.engine.domain.identity import IdentityGroup, IdentityResolution
from secops_engine_sdk.engine.workflows.correlate_silent_detections import is_noisy_entity

GRAPH_WORKERS = 2
SUMMARY_WORKERS = 3
MAX_GROUPS = 20
DEFAULT_LOOKBACK_DAYS = 30
WINDOW_MARGIN_DAYS = 7
GRAPH_RECEIVE_LIMIT = 200

# Shared local account names: the same userid exists on every host and users are not
# namespaced, so these never identify one person (Entity Merging doc, Scenario 5).
LOCAL_ACCOUNTS = {
    "root", "administrator", "admin", "guest", "system", "local system", "localsystem",
    "network service", "local service", "svc", "service", "postgres", "oracle", "ubuntu",
    "ec2-user", "nobody", "daemon", "www-data", "user", "test",
}

NOT_PIVOTABLE_TYPES = {
    "CVE", "CVEID", "GENERIC", "GENERICENTITY", "THREATSIGNATURE", "OUTCOME", "UNKNOWN",
    "PROCESS", "CHILDPROCESS", "PARENTPROCESS", "ALERT", "EVENT", "CREDITCARD", "THREATACTOR",
    "THREATCAMPAIGN", "EMAILSUBJECT", "CLUSTER", "APPLICATION", "USB",
}
USER_TYPES = {"USERUNIQNAME", "USERNAME", "USER", "USERID", "EMAIL", "EMAILADDRESS", "SID"}
HOST_TYPES = {"HOSTNAME", "HOST", "ASSET", "DEVICE"}
IP_TYPES = {"ADDRESS", "IP", "IPADDRESS", "SOURCEIP", "DESTINATIONIP"}
MAC_TYPES = {"MACADDRESS", "MAC"}
RESOURCE_TYPES = {"DEPLOYMENT", "RESOURCE", "CLOUDRESOURCE"}
HASH_TYPES = {"FILEHASH", "HASH", "MD5", "SHA1", "SHA256"}
URL_TYPES = {"DESTINATIONURL", "URL"}
DOMAIN_TYPES = {"DOMAIN", "DESTINATIONDOMAIN"}
FILE_TYPES = {"FILENAME", "FILE"}
PHONE_TYPES = {"PHONENUMBER", "PHONE"}

_SID_RE = re.compile(r"^S-1-\d+(-\d+)+$", re.IGNORECASE)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_IP_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-f:]+:[0-9a-f:]*$", re.IGNORECASE)
_SERVICE_PREFIX_RE = re.compile(r"^//[a-z0-9.-]+\.googleapis\.com/", re.IGNORECASE)
_SERVICE_ACCOUNT_PATH_RE = re.compile(r"/serviceaccounts/([^/]+)$", re.IGNORECASE)
# Alert context links that SOAR maps as URL entities but are not observables.
REFERENCE_URL_HOSTS = ("attack.mitre.org",)

# Alias priority for the canonical key (SecOps alias selection order).
USER_PRIORITY = ("windows_sid", "email", "userid", "employee_id", "product_object_id", "display_name")
HOST_PRIORITY = ("asset_id", "hostname", "mac", "ip")

# ECG user / asset fields -> our alias types.
_ECG_USER_FIELDS = {
    "userid": "userid", "emailAddresses": "email", "windowsSid": "windows_sid",
    "employeeId": "employee_id", "productObjectId": "product_object_id",
    "userDisplayName": "display_name", "phoneNumbers": "phone",
}
_ECG_ASSET_FIELDS = {
    "hostname": "hostname", "assetId": "asset_id", "mac": "mac", "ip": "ip",
    "productObjectId": "product_object_id",
}

# Alias types that identify a group strongly enough to merge on (display names and phone
# numbers only join a group the ECG already returned them for).
_MERGE_KEYS = {
    "user": ("windows_sid", "email", "userid", "employee_id", "product_object_id", "display_name", "phone"),
    "host": ("asset_id", "hostname", "mac", "ip", "product_object_id"),
}


def _norm(v: str) -> str:
    return v.strip().lower()


def classify_entity(entity_type: Optional[str], value: str) -> Tuple[Optional[str], Optional[str], str]:
    """(kind, alias_type, value) for a SOAR entity, or (None, None, reason) to skip it."""
    etype = (entity_type or "").replace(" ", "").replace("_", "").upper()
    val = (value or "").strip()
    if len(val) <= 2:
        return None, None, "too short to identify anything"
    if etype in NOT_PIVOTABLE_TYPES:
        return None, None, f"entity type {entity_type} is not pivotable in telemetry"
    if etype in PHONE_TYPES:
        return "user", "phone", val
    sa = _SERVICE_ACCOUNT_PATH_RE.search(val)
    if sa:  # projects/<p>/serviceAccounts/<email or unique numeric ID>
        tail = sa.group(1)
        if "@" in tail:
            return "user", "email", tail
        if tail.isdigit():
            return "user", "product_object_id", tail
    if etype in USER_TYPES or (_EMAIL_RE.match(val) and etype not in URL_TYPES | DOMAIN_TYPES):
        if _SID_RE.match(val):
            return "user", "windows_sid", val
        if _EMAIL_RE.match(val):
            return "user", "email", val
        if "\\" in val:  # DOMAIN\user
            val = val.split("\\")[-1]
        if _norm(val) in LOCAL_ACCOUNTS or is_noisy_entity(val):
            return None, None, "shared local or generic account name (not one person)"
        if " " in val:
            return "user", "display_name", value.strip()
        return "user", "userid", val
    if etype in IP_TYPES or (_IP_RE.match(val) and etype not in HOST_TYPES):
        if is_noisy_entity(val):
            return None, None, "noisy IP (loopback, multicast, link-local, public resolver, ...)"
        return "ip", "ip", val
    if etype in MAC_TYPES:
        return "host", "mac", val
    if etype in HOST_TYPES:
        if is_noisy_entity(val):
            return None, None, "noisy hostname"
        return "host", "hostname", val
    if etype in RESOURCE_TYPES or val.upper().startswith(("PROJECTS/", "//")):
        return "resource", "resource", val
    if etype in HASH_TYPES:
        return "file", {32: "md5", 40: "sha1", 64: "sha256"}.get(len(val), "hash"), val
    if etype in URL_TYPES:
        host = re.sub(r"^[a-z]+://", "", val.lower()).split("/")[0]
        if host in REFERENCE_URL_HOSTS:
            return None, None, f"reference link ({host}), not an observable"
        return "url", "url", val
    if etype in DOMAIN_TYPES:
        return "domain", "domain", val
    if etype in FILE_TYPES:
        if is_noisy_entity(val):
            return None, None, "generic binary name"
        return "file", "file_name", val
    return None, None, f"entity type {entity_type or 'unknown'} has no identity rule"


def _structural_key(kind: str, alias_type: str, value: str) -> str:
    v = _norm(value)
    if kind == "host" and alias_type == "hostname" and not _IP_RE.match(v):
        return "host:" + v.split(".")[0]
    if kind == "resource":
        return "resource:" + _SERVICE_PREFIX_RE.sub("", v)
    return f"{kind}:{alias_type}:{v}"


def _add_alias(group: IdentityGroup, alias_type: str, value: Any) -> None:
    vals = value if isinstance(value, list) else [value]
    bucket = group.aliases.setdefault(alias_type, [])
    known = {_norm(x) for x in bucket}
    for v in vals:
        if v is None or isinstance(v, (dict, list)):
            continue
        s = str(v).strip()
        if s and _norm(s) not in known:
            bucket.append(s)
            known.add(_norm(s))


def _canonical(group: IdentityGroup) -> str:
    order = USER_PRIORITY if group.kind == "user" else HOST_PRIORITY if group.kind == "host" else ()
    for t in order:
        vals = group.aliases.get(t) or []
        if vals:
            return _norm(vals[0]) if t != "display_name" else vals[0]
    first = next((v for vals in group.aliases.values() for v in vals), "")
    return _norm(first)


def _graph_record(ev: Any) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """(entity body, metadata) from an entity graph search result."""
    d = dict(ev) if isinstance(ev, dict) else {}
    outer = d.get("entity") if isinstance(d.get("entity"), dict) else d
    body = outer.get("entity") if isinstance(outer.get("entity"), dict) else outer
    meta = outer.get("metadata") if isinstance(outer.get("metadata"), dict) else {}
    return body, meta


def _graph_literal(v: str) -> str:
    return v.replace("\\", "\\\\").replace('"', '\\"')


class ResolveIdentitiesWorkflow:
    """Groups a case's involved entities into identities (``entity.identities.resolve``)."""

    def __init__(self, investigate_case: Callable[[str], Any], summarize_wf: Any, search_udm_wf: Any):
        self.investigate_case = investigate_case
        self.summarize_wf = summarize_wf
        self.search_udm_wf = search_udm_wf

    # -- public ---------------------------------------------------------------

    def execute(self, case_id: str, lookback_days: int = DEFAULT_LOOKBACK_DAYS,
                use_ecg: bool = True) -> IdentityResolution:
        inv = self.investigate_case(case_id)
        end = datetime.now(timezone.utc)
        created = getattr(inv, "create_time", None)
        start = end - timedelta(days=max(1, lookback_days))
        if created is not None and created - timedelta(days=WINDOW_MARGIN_DAYS) < start:
            start = created - timedelta(days=WINDOW_MARGIN_DAYS)
        return self.resolve(inv.entities, case_id=str(case_id), start=start, end=end, use_ecg=use_ecg)

    def resolve(self, entities: Iterable[Any], case_id: Optional[str] = None,
                start: Optional[datetime] = None, end: Optional[datetime] = None,
                use_ecg: bool = True) -> IdentityResolution:
        t0 = time.time()
        end = end or datetime.now(timezone.utc)
        start = start or end - timedelta(days=DEFAULT_LOOKBACK_DAYS)
        res = IdentityResolution(case_id=case_id, window_start=start.strftime("%Y-%m-%dT%H:%M:%SZ"),
                                 window_end=end.strftime("%Y-%m-%dT%H:%M:%SZ"))

        groups = self._fold_bare_resources(self._seed(entities, res))
        lookup_groups = [g for g in groups if g.kind in ("user", "host") and self._lookup_values(g)]
        if len(lookup_groups) > MAX_GROUPS:
            for g in lookup_groups[MAX_GROUPS:]:
                res.over_limit.append(_canonical(g))
            lookup_groups = lookup_groups[:MAX_GROUPS]
        if use_ecg and lookup_groups:
            self._ecg(lookup_groups, res)
        groups = self._merge(groups)
        self._heuristic_user_merge(groups)
        groups = self._fold_ips_into_hosts(self._merge(groups))
        for g in groups:
            g.canonical = _canonical(g)
        res.groups = sorted(groups, key=lambda g: (g.kind, g.canonical))
        res.duration_s = round(time.time() - t0, 2)
        return res

    # -- steps ----------------------------------------------------------------

    def _seed(self, entities: Iterable[Any], res: IdentityResolution) -> List[IdentityGroup]:
        by_key: Dict[str, IdentityGroup] = {}
        for ent in entities:
            ident = str(getattr(ent, "identifier", "") or "").strip()
            kind, alias_type, value_or_reason = classify_entity(getattr(ent, "entity_type", None), ident)
            if kind is None or alias_type is None:
                res.skipped[ident] = value_or_reason
                continue
            key = _structural_key(kind, alias_type, value_or_reason)
            group = by_key.get(key)
            if group is None:
                group = IdentityGroup(kind=kind, canonical="")
                by_key[key] = group
            _add_alias(group, alias_type, value_or_reason)
            if ident not in group.soar_entities:
                group.soar_entities.append(ident)
        return list(by_key.values())

    @staticmethod
    def _lookup_values(g: IdentityGroup) -> List[Tuple[str, str]]:
        """(alias type, value) pairs usable as ECG lookup keys for a group."""
        types = ("userid", "email", "windows_sid") if g.kind == "user" else ("hostname", "asset_id", "mac")
        return [(t, v) for t in types for v in g.aliases.get(t, [])]

    def _ecg(self, groups: List[IdentityGroup], res: IdentityResolution) -> None:
        summary_jobs = [(g, t, v) for g in groups if g.kind == "user"
                        for t, v in self._lookup_values(g) if t in ("userid", "email")][:MAX_GROUPS * 2]
        with ThreadPoolExecutor(max_workers=SUMMARY_WORKERS) as pool:
            summaries = list(pool.map(lambda job: self._summarize(job, res), summary_jobs))
        with ThreadPoolExecutor(max_workers=GRAPH_WORKERS) as pool:
            graphs = list(pool.map(lambda g: self._graph(g, res), groups))
        for (g, _t, _v), records in zip(summary_jobs, summaries, strict=True):
            self._absorb(g, records, "summarizeEntity")
        for g, records in zip(groups, graphs, strict=True):
            self._absorb(g, records, "entity graph")

    def _summarize(self, job: Tuple[IdentityGroup, str, str], res: IdentityResolution) -> List[Tuple[Dict[str, Any], Dict[str, Any]]]:
        _g, alias_type, value = job
        value_type = "EMAIL" if alias_type == "email" else "USERNAME"
        res.ecg_lookups += 1
        try:
            out = self.summarize_wf.execute(field_value=value, value_type=value_type,
                                            start_time=res.window_start, end_time=res.window_end)
        except Exception as exc:  # noqa: BLE001 - recorded per lookup, never hidden
            res.lookup_errors[f"summarizeEntity {value_type}={value}"] = f"{type(exc).__name__}: {exc}"
            return []
        raw = getattr(out, "raw", None) or {}
        return [(e.get("entity") or {}, e.get("metadata") or {}) for e in raw.get("entities") or [] if isinstance(e, dict)]

    def _graph(self, g: IdentityGroup, res: IdentityResolution) -> List[Tuple[Dict[str, Any], Dict[str, Any]]]:
        node = "user" if g.kind == "user" else "asset"
        fields = {"userid": "userid", "email": "email_addresses", "windows_sid": "windows_sid",
                  "hostname": "hostname", "asset_id": "asset_id", "mac": "mac"}
        clauses = []
        for t, v in self._lookup_values(g):
            clauses.append(f'graph.entity.{node}.{fields[t]} = "{_graph_literal(v)}" nocase')
            if t == "hostname" and "." in v and not _IP_RE.match(v):
                clauses.append(f'graph.entity.{node}.hostname = "{_graph_literal(v.split(".")[0])}" nocase')
        query = " OR ".join(dict.fromkeys(clauses))
        res.ecg_lookups += 1
        try:
            session = self.search_udm_wf.execute(request=SearchRequest(
                query=query, start_time=res.window_start, end_time=res.window_end,
                receive_limit=GRAPH_RECEIVE_LIMIT, batch_size=GRAPH_RECEIVE_LIMIT))
            if getattr(session, "lifecycle", None) == LifecycleState.FAILED:
                session.raise_for_failure()
        except Exception as exc:  # noqa: BLE001 - recorded per lookup, never hidden
            res.lookup_errors[f"entity graph {query}"] = f"{type(exc).__name__}: {exc}"
            return []
        return [_graph_record(ev) for ev in session.events]

    def _absorb(self, g: IdentityGroup, records: List[Tuple[Dict[str, Any], Dict[str, Any]]], source: str) -> None:
        node_key, mapping = ("user", _ECG_USER_FIELDS) if g.kind == "user" else ("asset", _ECG_ASSET_FIELDS)
        confirmed = False
        for body, meta in records:
            node = body.get(node_key) if isinstance(body.get(node_key), dict) else None
            if not node:
                continue
            confirmed = True
            for ecg_field, alias_type in mapping.items():
                if node.get(ecg_field) is not None:
                    _add_alias(g, alias_type, node.get(ecg_field))
            labels = (meta.get("eventMetadata") or {}).get("baseLabels") or {}
            for lt in labels.get("logTypes") or ([meta.get("logType")] if meta.get("logType") else []):
                if lt not in g.log_types:
                    g.log_types.append(lt)
            ns = body.get("namespace")
            for n in (ns if isinstance(ns, list) else [ns] if ns else []):
                if n not in g.namespaces:
                    g.namespaces.append(n)
        if confirmed:
            g.resolved_by = "ecg"
            note = f"confirmed by {source}"
            if note not in g.notes:
                g.notes.append(note)

    @staticmethod
    def _merge(groups: List[IdentityGroup]) -> List[IdentityGroup]:
        """Merges groups of the same kind that share any strong alias (union-find)."""
        parent = list(range(len(groups)))

        def find(i: int) -> int:
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i

        owner: Dict[str, int] = {}
        for i, g in enumerate(groups):
            keys = _MERGE_KEYS.get(g.kind)
            pairs = ([(t, v) for t in keys for v in g.aliases.get(t, [])] if keys
                     else [(t, v) for t, vals in g.aliases.items() for v in vals])
            for t, v in pairs:
                k = f"{g.kind}:{t}:{_structural_key(g.kind, t, v)}"
                if k in owner:
                    a, b = find(owner[k]), find(i)
                    if a != b:
                        parent[b] = a
                else:
                    owner[k] = i
        merged: Dict[int, IdentityGroup] = {}
        for i, g in enumerate(groups):
            root = find(i)
            if root not in merged:
                merged[root] = g
                continue
            tgt = merged[root]
            for t, vals in g.aliases.items():
                _add_alias(tgt, t, vals)
            for attr in ("soar_entities", "log_types", "namespaces", "notes"):
                bucket = getattr(tgt, attr)
                for x in getattr(g, attr):
                    if x not in bucket:
                        bucket.append(x)
            if g.resolved_by == "ecg":
                tgt.resolved_by = "ecg"
        return list(merged.values())

    @staticmethod
    def _fold_bare_resources(groups: List[IdentityGroup]) -> List[IdentityGroup]:
        """A bare resource name (no path) joins the one resource path whose last segment
        equals it, for example CUSTOMERS and .../tables/customers. Ambiguous names stay apart."""
        paths = [g for g in groups if g.kind == "resource" and any("/" in v for v in g.aliases.get("resource", []))]
        out: List[IdentityGroup] = []
        for g in groups:
            vals = g.aliases.get("resource", []) if g.kind == "resource" else []
            if not vals or any("/" in v for v in vals):
                out.append(g)
                continue
            name = _norm(vals[0])
            matches = [p for p in paths if any(_norm(v).rstrip("/").split("/")[-1] == name for v in p.aliases["resource"])]
            if len(matches) != 1:
                out.append(g)
                continue
            target = matches[0]
            _add_alias(target, "resource", vals)
            for ident in g.soar_entities:
                if ident not in target.soar_entities:
                    target.soar_entities.append(ident)
        return out

    @staticmethod
    def _fold_ips_into_hosts(groups: List[IdentityGroup]) -> List[IdentityGroup]:
        """An IP entity joins the host group whose ECG record lists it (IPs are volatile, so
        only when the ECG said so for this window; the IP alone never creates a host)."""
        host_by_ip: Dict[str, IdentityGroup] = {}
        for g in groups:
            if g.kind == "host" and g.resolved_by == "ecg":
                for ip in g.aliases.get("ip", []):
                    host_by_ip.setdefault(_norm(ip), g)
        out: List[IdentityGroup] = []
        for g in groups:
            host = host_by_ip.get(_norm(g.aliases.get("ip", [""])[0])) if g.kind == "ip" else None
            if host is None:
                out.append(g)
                continue
            for ident in g.soar_entities:
                if ident not in host.soar_entities:
                    host.soar_entities.append(ident)
            note = f"IP {g.aliases['ip'][0]} listed on this host's ECG record (IPs are volatile)"
            if note not in host.notes:
                host.notes.append(note)
        return out

    @staticmethod
    def _heuristic_user_merge(groups: List[IdentityGroup]) -> None:
        """Fallback for users the ECG did not confirm: email local part == userid."""
        users = [g for g in groups if g.kind == "user"]
        by_userid: Dict[str, IdentityGroup] = {}
        for g in users:
            for u in g.aliases.get("userid", []):
                by_userid.setdefault(_norm(u), g)
        for g in users:
            if g.resolved_by == "ecg":
                continue
            for e in list(g.aliases.get("email", [])):
                other = by_userid.get(_norm(e).split("@")[0])
                if other is not None and other is not g and other.resolved_by != "ecg":
                    _add_alias(other, "email", e)
                    _add_alias(g, "userid", other.aliases["userid"][0])
                    for grp in (g, other):
                        grp.resolved_by = "heuristic"
                        note = "email local part matched userid (no ECG record)"
                        if note not in grp.notes:
                            grp.notes.append(note)


def scope_forms(group: IdentityGroup) -> Dict[str, List[str]]:
    """Alias values to query per alias type, with case variants (UDM equality is case-sensitive)."""
    out: Dict[str, List[str]] = {}
    for t, vals in group.aliases.items():
        if t in ("display_name", "phone", "product_object_id", "employee_id"):
            continue
        forms: List[str] = []
        seen: Set[str] = set()
        for v in vals:
            variants = [v, v.lower(), v.upper()]
            if t == "hostname" and "." in v and not _IP_RE.match(v):
                short = v.split(".")[0]
                variants += [short, short.lower(), short.upper()]
            for x in variants:
                if x not in seen:
                    seen.add(x)
                    forms.append(x)
        out[t] = forms
    return out
