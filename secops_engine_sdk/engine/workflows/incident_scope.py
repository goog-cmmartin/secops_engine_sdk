"""Incident scope: blast radius of a case from its resolved identities (``incident.scope``).

1. Resolve the case's entities into identities (``entity.identities.resolve``).
2. For every identity, run bounded synchronous aggregates over **every** alias and case
   variant (``scope_forms``), because an event is only findable by the alias written on it
   and UDM equality is case-sensitive:
   - user: hosts where the user acted (``principal.user.userid``) and hosts where the user
     was the target account (``target.user.userid``);
   - host: users acting on it (``principal.hostname``) and who reached it
     (``target.hostname``);
   - IP: hosts seen with it as principal or target.
   Day buckets give first and last seen. ``search.udm.aggregate`` is limited to a 7-day
   lookback, so the scope window is at most 7 days.
3. Rank open cases sharing the case's identities (case search by entity per alias).
4. List alerts whose playbook is waiting on a person or still running.

Counterparts that match no identity of the case are reported as ``new_users`` /
``new_hosts``: the leads for widening the incident. Read-only; every query is bounded and
failures are recorded per query.
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from secops_engine_sdk.engine.domain import CaseSearchPrefix, CaseSearchQuery
from secops_engine_sdk.engine.domain.identity import IdentityGroup, IdentityResolution
from secops_engine_sdk.engine.domain.incident import IncidentScope, ScopeFootprint
from secops_engine_sdk.engine.workflows.correlate_silent_detections import is_noisy_entity
from secops_engine_sdk.engine.workflows.entity_identity import scope_forms

AGGREGATE_WORKERS = 3
CASE_SEARCH_WORKERS = 3
MAX_AGGREGATE_QUERIES = 30
MAX_CASE_SEARCHES = 15
MAX_SCOPE_HOURS = 168
ROW_LIMIT = 500
PENDING_PLAYBOOK_STATES = ("PENDING", "IN_PROGRESS", "RUNNING", "QUEUED")

# (identity kind, alias type, filter field, group_by fields, counterpart kind per group field)
_QUERY_PLAN: Tuple[Tuple[str, str, str, Tuple[str, ...], Tuple[str, ...]], ...] = (
    ("user", "userid", "principal.user.userid", ("principal.hostname",), ("host",)),
    ("user", "userid", "target.user.userid", ("principal.hostname", "target.hostname"), ("host", "host")),
    ("host", "hostname", "principal.hostname", ("principal.user.userid",), ("user",)),
    ("host", "hostname", "target.hostname", ("principal.user.userid", "principal.hostname"), ("user", "host")),
    ("ip", "ip", "principal.ip", ("principal.hostname",), ("host",)),
    ("ip", "ip", "target.ip", ("target.hostname",), ("host",)),
)


def _literal(v: str) -> str:
    return v.replace("\\", "\\\\").replace('"', '\\"')


def _or_filter(field_path: str, values: List[str]) -> str:
    return " OR ".join(f'{field_path} = "{_literal(v)}"' for v in values)


class IncidentScopeWorkflow:
    """Builds the blast radius of a case from its resolved identities."""

    def __init__(self, resolve: Callable[..., IdentityResolution], aggregate: Callable[..., Any],
                 search_cases_wf: Any, investigate_case: Callable[[str], Any]):
        self.resolve = resolve
        self.aggregate = aggregate
        self.search_cases_wf = search_cases_wf
        self.investigate_case = investigate_case

    def execute(self, case_id: str, lookback_hours: int = MAX_SCOPE_HOURS,
                include_related_cases: bool = True) -> IncidentScope:
        t0 = time.time()
        hours = max(1, min(int(lookback_hours), MAX_SCOPE_HOURS))
        resolution = self.resolve(case_id)
        scope = IncidentScope(case_id=case_id, identities=list(resolution.groups),
                              skipped_entities=dict(resolution.skipped))
        if hours < lookback_hours:
            scope.notes.append(f"Scope window capped at {MAX_SCOPE_HOURS} h (aggregate limit).")
        if resolution.lookup_errors:
            scope.notes.append(f"{len(resolution.lookup_errors)} identity lookup(s) failed; "
                               "some identities may be split or missing aliases.")

        jobs = self._plan(resolution.groups, scope)
        with ThreadPoolExecutor(max_workers=AGGREGATE_WORKERS) as pool:
            results = list(pool.map(lambda job: self._run(job, hours, scope), jobs))
        self._footprints(resolution.groups, jobs, results, scope)

        if include_related_cases:
            self._related_cases(case_id, resolution.groups, scope)
        self._pending_playbooks(case_id, scope)
        scope.duration_s = round(time.time() - t0, 2)
        return scope

    # -- aggregates -----------------------------------------------------------

    def _plan(self, groups: List[IdentityGroup], scope: IncidentScope) -> List[Tuple[IdentityGroup, Tuple[Any, ...], List[str]]]:
        jobs = []
        for g in groups:
            forms = scope_forms(g)
            for plan in _QUERY_PLAN:
                kind, alias_type = plan[0], plan[1]
                if g.kind != kind or not forms.get(alias_type):
                    continue
                if g.kind == "host" and alias_type == "hostname" and not forms.get("hostname"):
                    continue
                jobs.append((g, plan, forms[alias_type]))
        if len(jobs) > MAX_AGGREGATE_QUERIES:
            for g, plan, _ in jobs[MAX_AGGREGATE_QUERIES:]:
                scope.truncated_queries.append(f"{g.canonical} via {plan[2]} (query cap {MAX_AGGREGATE_QUERIES})")
            jobs = jobs[:MAX_AGGREGATE_QUERIES]
        return jobs

    def _run(self, job: Tuple[IdentityGroup, Tuple[Any, ...], List[str]], hours: int, scope: IncidentScope) -> Optional[Any]:
        g, plan, values = job
        flt = _or_filter(plan[2], values)
        scope.queries_run += 1
        try:
            res = self.aggregate(filter=flt, group_by=list(plan[3]), time_bucket="day",
                                 lookback_hours=hours, limit=ROW_LIMIT)
        except Exception as exc:  # noqa: BLE001 - recorded per query, never hidden
            scope.query_errors[f"{g.canonical} via {plan[2]}"] = f"{type(exc).__name__}: {exc}"
            return None
        if getattr(res, "truncated", False):
            scope.truncated_queries.append(f"{g.canonical} via {plan[2]} (row limit {ROW_LIMIT})")
        if scope.window_start is None and getattr(res, "time_window", None):
            scope.window_start = res.time_window.get("startTime")
            scope.window_end = res.time_window.get("endTime")
        retries = len(getattr(res, "api_retries", []) or [])
        if retries:
            scope.notes.append(f"{g.canonical} via {plan[2]}: {retries} API retr(y/ies) (quota backoff).")
        return res

    def _footprints(self, groups: List[IdentityGroup], jobs: List[Any], results: List[Any], scope: IncidentScope) -> None:
        known = self._known_aliases(groups)
        acc: Dict[Tuple[str, str, str], ScopeFootprint] = {}
        for (g, plan, _values), res in zip(jobs, results, strict=True):
            if res is None:
                continue
            for row in res.rows:
                for dim, ckind in zip(plan[3], plan[4], strict=True):
                    raw_val = (row.dims or {}).get(dim)
                    if not raw_val or is_noisy_entity(str(raw_val)):
                        continue
                    norm = self._norm_counterpart(ckind, str(raw_val))
                    if ckind == "host" and g.kind == "host" and norm in known["host"].get(g.canonical, set()):
                        continue  # the host itself
                    key = (g.canonical, ckind, norm)
                    fp = acc.get(key)
                    if fp is None:
                        fp = ScopeFootprint(identity=g.canonical, identity_kind=g.kind, identity_label=g.label,
                                            counterpart_kind=ckind,
                                            counterpart=norm, in_case=norm in known[ckind]["*"])
                        acc[key] = fp
                    if str(raw_val) not in fp.observed_forms:
                        fp.observed_forms.append(str(raw_val))
                    fp.event_count += int(row.count or 0)
                    if plan[2] not in fp.via:
                        fp.via.append(plan[2])
                    if row.bucket is not None:
                        fp.first_seen = row.bucket if fp.first_seen is None or row.bucket < fp.first_seen else fp.first_seen
                        fp.last_seen = row.bucket if fp.last_seen is None or row.bucket > fp.last_seen else fp.last_seen
        scope.footprints = sorted(acc.values(), key=lambda f: (f.identity, -f.event_count))
        users = {g.label for g in groups if g.kind == "user"}
        hosts = {self._norm_counterpart("host", g.label) for g in groups if g.kind == "host"}
        new_users = {f.counterpart for f in scope.footprints if f.counterpart_kind == "user" and not f.in_case}
        new_hosts = {f.counterpart for f in scope.footprints if f.counterpart_kind == "host" and not f.in_case}
        scope.affected_users = sorted(users | new_users)
        scope.affected_hosts = sorted(hosts | new_hosts)
        scope.new_users, scope.new_hosts = sorted(new_users), sorted(new_hosts)

    @staticmethod
    def _norm_counterpart(kind: str, value: str) -> str:
        v = value.strip().lower()
        return v.split(".")[0] if kind == "host" and not v.replace(".", "").isdigit() else v

    @staticmethod
    def _known_aliases(groups: List[IdentityGroup]) -> Dict[str, Dict[str, Set[str]]]:
        """Normalised aliases per kind ('*' = all groups of that kind, else per canonical)."""
        out: Dict[str, Dict[str, Set[str]]] = {"user": {"*": set()}, "host": {"*": set()}}
        for g in groups:
            if g.kind == "user":
                vals = {v.lower() for v in g.values("userid", "email")}
                vals |= {v.lower().split("@")[0] for v in g.values("email")}
            elif g.kind == "host":
                vals = {v.lower().split(".")[0] for v in g.values("hostname")}
                vals |= {v.lower().rstrip("$") for v in g.values("asset_id")}
            else:
                continue
            out[g.kind]["*"] |= vals
            out[g.kind][g.canonical] = vals
        return out

    # -- related cases and playbooks ------------------------------------------

    def _related_cases(self, case_id: str, groups: List[IdentityGroup], scope: IncidentScope) -> None:
        probes: List[Tuple[IdentityGroup, str]] = []
        for g in groups:
            if g.kind not in ("user", "host", "ip"):
                continue
            for v in g.values("userid", "email", "hostname", "ip")[:2]:
                probes.append((g, v))
        if len(probes) > MAX_CASE_SEARCHES:
            scope.notes.append(f"Related-case search limited to {MAX_CASE_SEARCHES} aliases.")
            probes = probes[:MAX_CASE_SEARCHES]

        def _search(probe: Tuple[IdentityGroup, str]) -> List[Any]:
            g, value = probe
            scope.queries_run += 1
            try:
                batch = self.search_cases_wf.execute(CaseSearchQuery(
                    query_text=CaseSearchPrefix.ENTITY.apply(value), page_size=50))
                return list(batch.results)
            except Exception as exc:  # noqa: BLE001 - recorded per query, never hidden
                scope.query_errors[f"case search {value}"] = f"{type(exc).__name__}: {exc}"
                return []

        with ThreadPoolExecutor(max_workers=CASE_SEARCH_WORKERS) as pool:
            hits = list(pool.map(_search, probes))
        by_case: Dict[str, Dict[str, Any]] = {}
        for (g, _v), items in zip(probes, hits, strict=True):
            for item in items:
                cid = str(getattr(item, "case_id", "") or "")
                if not cid or cid == str(case_id) or getattr(item, "is_closed", False):
                    continue
                entry = by_case.setdefault(cid, {
                    "case_id": cid, "title": getattr(item, "title", ""),
                    "priority": getattr(getattr(item, "priority", None), "value", None),
                    "stage": getattr(item, "stage", None), "is_incident": bool(getattr(item, "is_incident", False)),
                    "shared_identities": [],
                })
                if g.canonical not in entry["shared_identities"]:
                    entry["shared_identities"].append(g.canonical)
        ranked = sorted(by_case.values(), key=lambda e: (-len(e["shared_identities"]), e["case_id"]))
        for e in ranked:
            e["shared_identities_count"] = len(e["shared_identities"])
        scope.related_open_cases = ranked

    def _pending_playbooks(self, case_id: str, scope: IncidentScope) -> None:
        try:
            inv = self.investigate_case(case_id)
        except Exception as exc:  # noqa: BLE001 - recorded, never hidden
            scope.query_errors["case investigate (playbooks)"] = f"{type(exc).__name__}: {exc}"
            return
        for a in getattr(inv, "alerts", []) or []:
            status = str(getattr(a, "playbook_status", "") or "").upper()
            if status.startswith(PENDING_PLAYBOOK_STATES):
                scope.pending_playbooks.append({
                    "case_alert_id": getattr(a, "case_alert_id", None),
                    "alert": getattr(a, "display_name", None),
                    "playbook": getattr(a, "attached_playbook_name", None),
                    "status": status,
                })
