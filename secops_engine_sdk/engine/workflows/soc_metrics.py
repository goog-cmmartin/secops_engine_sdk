"""``soc.metrics``: configurable MTTx KPIs from SOAR case data in native dashboards.

Data (verified on gus-sdl, 2027-01-01):
- ``case_history`` (event_time, case_activity, stage, status, priority, assignee, sla_type,
  ...) and ``case`` (create_time, environment, priority, status, tags, closure_details,
  alerts with their UDM events) are dashboard data sources. They cannot be joined in one
  query, so the SDK runs one per-case aggregate query on each and joins them by case ID.
- Results are capped at the query ``limit``, at most 10,000 rows. Windows longer than
  7 days are split into 7-day chunks, and per-case aggregates are merged across chunks.
- There is no percentile function: median and p90 are computed here from per-case values.

Default definitions follow the recommended stages and tags (see ``MttxDefinitions``):
MTTD = case created - earliest alert event; MTTA = first action (first STAGE_CHANGE after
creation) - created; MTTC = entering a containment stage - first action; MTTR = resolved
(a closed stage or the case closed, whichever first) - first action. Stages and tags are
checked against the tenant before anything is computed; mismatches become warnings.
"""

import math
import re
import statistics
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from secops_engine_sdk.engine.domain.soc_metrics import (
    OUTCOMES,
    CaseMetrics,
    KpiStat,
    MttxDefinitions,
    RuleSignal,
    SocMetrics,
)

BIG = 9999999999
ROW_LIMIT = 10000
CHUNK_DAYS = 7
MAX_DAYS = 90
WORKERS = 3
TOP_RULES = 15
TOP_CLOSURES = 10
_DASHES = re.compile(r"\s*[\u2010-\u2015\-]\s*")
_EVENT = "case.alerts.metadata.collection_elements.references.event.metadata"

DEFINITION_TEXT = {
    "mttd": "case created - earliest event time among the case's alerts",
    "mtta": "first action (first {first} after creation) - case created",
    "mttc": "first entry into a containment stage ({stages}) - first action",
    "mttr": "first resolution ({resolved}) - first action",
    "ingest_latency": "first ingestion - earliest event time (earliest event of the case; pipeline health, not MTTD)",
}


def _lit(value: str) -> str:
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'


def norm_tag(value: str) -> str:
    """Tag comparison key: case, spacing and dash style ignored."""
    return _DASHES.sub("-", " ".join(str(value).split())).lower()


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_end_time(value: Optional[str], now: datetime) -> datetime:
    """Parses an ISO 8601 ``end_time`` (UTC if no offset); ``None`` means now. Never after now."""
    if value is None or str(value).strip() == "":
        return now
    text = str(value).strip().replace("Z", "+00:00")
    try:
        end = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"end_time must be ISO 8601, for example 2026-12-28T00:00:00Z; got {value!r}.") from exc
    if end.tzinfo is None:
        end = end.replace(tzinfo=timezone.utc)
    if end > now:
        raise ValueError(f"end_time {value!r} is in the future.")
    return end


def _first(values: Any) -> str:
    vals = [str(v) for v in (values or []) if v not in (None, "")]
    return vals[0] if vals else ""


def stat(name: str, definition: str, values: List[float], eligible: int) -> KpiStat:
    out = KpiStat(name=name, definition=definition, count=len(values), eligible=eligible)
    if eligible:
        out.completion_rate = round(len(values) / eligible, 3)
    if values:
        ordered = sorted(values)
        out.median_s = float(statistics.median(ordered))
        out.p90_s = float(ordered[max(0, math.ceil(0.9 * len(ordered)) - 1)])  # nearest rank
        out.mean_s = round(float(statistics.mean(ordered)), 1)
    return out


class SocMetricsWorkflow:
    def __init__(self, adapter: Any, list_open_cases: Optional[Callable[[], Any]] = None,
                 now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        self.adapter = adapter
        self.list_open_cases = list_open_cases
        self.now = now

    # -- queries -------------------------------------------------------------------

    @staticmethod
    def history_query(defs: MttxDefinitions, contained: List[str], resolved: List[str]) -> str:
        fa = " or ".join(f"case_history.case_activity = {_lit(a)}" for a in defs.first_action_activities)
        cont = " or ".join(f"case_history.stage = {_lit(s)}" for s in contained)
        res_parts = [f"case_history.stage = {_lit(s)}" for s in resolved]
        if defs.resolved_on_close:
            res_parts += ['case_history.status = "CLOSED"', 'case_history.case_activity = "CLOSE_CASE"']
        res = " or ".join(res_parts)
        optional = ""
        if cont:
            optional += f"    $contained = min(if({cont}, case_history.event_time.seconds, {BIG}))\n"
        if res:
            optional += f"    $resolved = min(if({res}, case_history.event_time.seconds, {BIG}))\n"
        return f"""$case_id = case_history.case_response_platform_info.case_id
match:
    $case_id
outcome:
    $created = min(if(case_history.case_activity = "CREATE_CASE", case_history.event_time.seconds, {BIG}))
    $first_action_times = array_distinct(if({fa}, case_history.event_time.seconds, 0))
{optional}    $first_assign = min(if(case_history.case_activity = "ASSIGNEE_CHANGE", case_history.event_time.seconds, {BIG}))
    $last_close = max(if(case_history.case_activity = "CLOSE_CASE", case_history.event_time.seconds, 0))
    $reopens = sum(if(case_history.case_activity = "REOPEN_CASE", 1, 0))
    $sla_breaches = sum(if(case_history.case_activity = "EXCEEDED_SLA", 1, 0))
limit:
    {ROW_LIMIT}"""

    @staticmethod
    def case_query() -> str:
        ev = f"{_EVENT}.event_timestamp.seconds"
        ing = f"{_EVENT}.ingested_timestamp.seconds"
        return f"""$case_id = case.response_platform_info.response_platform_id
match:
    $case_id
outcome:
    $created = max(case.create_time.seconds)
    $first_event = min(if(cast.as_int({ev}) > 0, {ev}, {BIG}))
    $first_ingest = min(if(cast.as_int({ing}) > 0, {ing}, {BIG}))
    $environment = array_distinct(case.environment)
    $priority = array_distinct(case.priority)
    $status = array_distinct(case.status)
    $tags = array_distinct(case.tags.name)
    $reason = array_distinct(case.closure_details.reason)
    $root_cause = array_distinct(case.closure_details.root_cause)
    $closed_action = array_distinct(case.closure_details.case_closed_action)
    $rules = array_distinct(case.alerts.metadata.detection.rule_name)
limit:
    {ROW_LIMIT}"""

    # -- tenant validation -----------------------------------------------------------

    def _names(self, call: Callable[..., Dict[str, Any]], key: str) -> List[str]:
        names: List[str] = []
        token: Optional[str] = None
        for _ in range(20):
            res = call(page_token=token) if token else call()
            names += [str(x.get("displayName") or x.get("name") or "") for x in (res.get(key) or [])]
            token = res.get("nextPageToken")
            if not token:
                break
        return [n for n in names if n]

    def _validate(self, defs: MttxDefinitions, out: SocMetrics) -> Tuple[List[str], List[str]]:
        v: Dict[str, Any] = {}
        try:
            stages = self._names(self.adapter.list_case_stage_definitions, "caseStageDefinitions")
        except Exception as exc:  # noqa: BLE001 - recorded; configured names are used as given
            stages = []
            out.warnings.append(f"Could not read stage definitions ({type(exc).__name__}: {exc}); "
                                "configured stage names are used unchecked.")
        by_low = {s.lower(): s for s in stages}

        def pick(wanted: List[str], label: str) -> List[str]:
            if not stages:
                return list(wanted)
            found = [by_low[w.lower()] for w in wanted if w.lower() in by_low]
            if wanted and not found:
                out.warnings.append(f"No {label} stage found (looked for {wanted}); tenant stages: "
                                    f"{', '.join(stages)}. Pass definitions to map yours.")
            return found

        contained = pick(defs.contained_stages, "containment")
        resolved = pick(defs.resolved_stages, "resolved")
        v["tenant_stages"] = stages
        v["contained_stages_used"] = contained
        v["resolved_stages_used"] = resolved
        try:
            tags = self._names(self.adapter.list_case_tag_definitions, "caseTagDefinitions")
        except Exception as exc:  # noqa: BLE001 - recorded, never hidden
            tags = []
            out.warnings.append(f"Could not read tag definitions ({type(exc).__name__}: {exc}).")
        if tags:
            known = {norm_tag(t) for t in tags}
            matched = [t for t in defs.outcome_tags if norm_tag(t) in known]
            v["outcome_tags_matched"] = matched
            if defs.outcome_tags and not matched:
                hints = [t for t in tags if re.search(r"positive|benign|false|noise", t, re.I)][:10]
                out.warnings.append(
                    f"None of the outcome tags {list(defs.outcome_tags)} exist in this tenant"
                    + (f"; candidates: {hints}" if hints else "")
                    + ". Outcome-based figures will be 'unknown' unless outcome_tags is mapped.")
        out.validation = v
        return contained, resolved

    # -- run -----------------------------------------------------------------------

    def _windows(self, start: datetime, end: datetime) -> List[Tuple[str, str]]:
        out: List[Tuple[str, str]] = []
        cur = start
        while cur < end:
            nxt = min(cur + timedelta(days=CHUNK_DAYS), end)
            out.append((_iso(cur), _iso(nxt)))
            cur = nxt
        return out

    def _query(self, text: str, window: Tuple[str, str]) -> List[Dict[str, Any]]:
        res = self.adapter.execute_dashboard_query(query_text=text, start_time=window[0], end_time=window[1])
        return list(res.rows)

    def execute(self, days: int = 7, definitions: Any = None, environments: Optional[List[str]] = None,
                priorities: Optional[List[str]] = None, outcomes: Optional[List[str]] = None,
                rules: Optional[List[str]] = None, include_cases: bool = False,
                include_workload: bool = True, end_time: Optional[str] = None) -> SocMetrics:
        t0 = time.time()
        n = int(days)
        if not 1 <= n <= MAX_DAYS:
            raise ValueError(f"days must be between 1 and {MAX_DAYS}.")
        defs = MttxDefinitions.from_value(definitions)
        if not defs.first_action_activities:
            raise ValueError("first_action_activities must name at least one case-history activity.")
        now = self.now()
        end = parse_end_time(end_time, now)
        start = end - timedelta(days=n)
        if (now - start).days > MAX_DAYS:
            raise ValueError(f"The window must start within the last {MAX_DAYS} days; it starts {_iso(start)}.")
        out = SocMetrics(window_days=n, start_time=_iso(start), end_time=_iso(end), observed_until=_iso(now),
                         definitions={k: getattr(defs, k) for k in defs.__dataclass_fields__},
                         filters={"environments": environments or [], "priorities": priorities or [],
                                  "outcomes": outcomes or [], "rules": rules or []})
        contained, resolved = self._validate(defs, out)
        hq, cq = self.history_query(defs, contained, resolved), self.case_query()
        out.queries = {"case_history": hq, "case": cq}

        windows = self._windows(start, now)  # to now: later actions on the cohort still count
        jobs = [(name, text, w) for w in windows for name, text in (("case_history", hq), ("case", cq))]
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            results = list(pool.map(lambda j: self._query(j[1], j[2]), jobs))
        history: Dict[str, Dict[str, Any]] = {}
        cases: Dict[str, Dict[str, Any]] = {}
        for (name, _, w), rows in zip(jobs, results, strict=True):
            if len(rows) >= ROW_LIMIT:
                out.warnings.append(f"{name} query for {w[0]}..{w[1]} returned {ROW_LIMIT} rows (the maximum); "
                                    "results are incomplete. Use a shorter window.")
            for r in rows:
                if name == "case_history":
                    merge_history(history, r)
                else:
                    merge_case(cases, r)

        start_s = int(start.timestamp())
        end_s = int(end.timestamp())
        cohort = [cid for cid, h in history.items() if start_s <= h["created"] < end_s]
        metrics = [self._case(cid, history[cid], cases.get(cid, {}), defs) for cid in cohort]
        missing_case = sum(1 for cid in cohort if cid not in cases)
        if missing_case:
            out.warnings.append(f"{missing_case} case(s) have history but no case record in the window.")
        conflicts = sum(1 for m in metrics if outcome_conflict(m.tags, defs))
        if conflicts:
            out.warnings.append(f"{conflicts} case(s) carry more than one outcome tag; precedence used: "
                                "TRUE_POSITIVE > BENIGN > FALSE_POSITIVE.")
        metrics = self._filter(metrics, environments, priorities, outcomes, rules)
        self._summarise(out, metrics, history, defs, contained, resolved)
        if include_workload:
            self._workload(out)
        self._sla_definitions(out)
        if include_cases:
            out.case_metrics = metrics
        out.duration_s = round(time.time() - t0, 2)
        return out

    @staticmethod
    def _case(cid: str, h: Dict[str, Any], c: Dict[str, Any], defs: MttxDefinitions) -> CaseMetrics:
        created = int(h["created"])
        m = CaseMetrics(case_id=cid, created=created, environment=_first(c.get("environment")),
                        priority=_first(c.get("priority")), status=_first(c.get("status")),
                        tags=[str(t) for t in (c.get("tags") or []) if t], rules=[str(r) for r in (c.get("rules") or []) if r],
                        closure_reason=_first(c.get("reason")), root_cause=_first(c.get("root_cause")),
                        closed_action=_first(c.get("closed_action")), reopens=int(h.get("reopens") or 0),
                        sla_breaches=int(h.get("sla_breaches") or 0))
        fa_times = [int(t) for t in h.get("first_action_times") or [] if int(t or 0) > created]
        fa = min(fa_times) if fa_times else None
        if fa is not None:
            m.mtta = fa - created
            if int(h.get("contained") or BIG) < BIG and int(h["contained"]) >= fa:
                m.mttc = int(h["contained"]) - fa
            if int(h.get("resolved") or BIG) < BIG and int(h["resolved"]) >= fa:
                m.mttr = int(h["resolved"]) - fa
        first_event = int(c.get("first_event") or BIG)
        if first_event < BIG and created >= first_event:
            m.mttd = created - first_event
        first_ingest = int(c.get("first_ingest") or BIG)
        if first_event < BIG and first_ingest < BIG and first_ingest >= first_event:
            m.ingest_latency = first_ingest - first_event
        m.outcome = outcome_of(m.tags, m.closure_reason, defs)
        return m

    @staticmethod
    def _filter(metrics: List[CaseMetrics], environments: Optional[List[str]], priorities: Optional[List[str]],
                outcomes: Optional[List[str]], rules: Optional[List[str]]) -> List[CaseMetrics]:
        def pnorm(p: str) -> str:
            p = str(p).upper()
            return p if p.startswith("PRIORITY_") else f"PRIORITY_{p}"
        envs = {e.lower() for e in environments or []}
        prios = {pnorm(p) for p in priorities or []}
        outs = {o.upper() for o in outcomes or []}
        bad = outs - set(OUTCOMES) - {"UNKNOWN"}
        if bad:
            raise ValueError(f"outcomes must be among {list(OUTCOMES) + ['UNKNOWN']}; got {sorted(bad)}.")
        rl = [r.lower() for r in rules or []]
        keep = []
        for m in metrics:
            if envs and m.environment.lower() not in envs:
                continue
            if prios and m.priority not in prios:
                continue
            if outs and (m.outcome or "UNKNOWN") not in outs:
                continue
            if rl and not any(x in r.lower() for r in m.rules for x in rl):
                continue
            keep.append(m)
        return keep

    def _summarise(self, out: SocMetrics, metrics: List[CaseMetrics], history: Dict[str, Dict[str, Any]],
                   defs: MttxDefinitions, contained: List[str], resolved: List[str]) -> None:
        total = len(metrics)
        out.cases = total
        res_text = " or ".join([f"stage {s}" for s in resolved] + (["case closed"] if defs.resolved_on_close else []))
        text = {
            "mttd": DEFINITION_TEXT["mttd"],
            "mtta": DEFINITION_TEXT["mtta"].format(first=" or ".join(defs.first_action_activities)),
            "mttc": DEFINITION_TEXT["mttc"].format(stages=", ".join(contained) or "none found"),
            "mttr": DEFINITION_TEXT["mttr"].format(resolved=res_text or "none"),
            "ingest_latency": DEFINITION_TEXT["ingest_latency"],
        }

        def kpis(group: List[CaseMetrics]) -> Dict[str, KpiStat]:
            res = {k: stat(k.upper(), text[k], [getattr(m, k) for m in group if getattr(m, k) is not None], len(group))
                   for k in ("mttd", "mtta", "mttc", "mttr", "ingest_latency")}
            if not contained:
                res["mttc"].skipped = "No containment stage in this tenant matches the definitions."
            return res

        out.kpis = kpis(metrics)
        if contained and total and out.kpis["mttc"].count == 0:
            out.warnings.append(f"No case entered a containment stage ({', '.join(contained)}) after its first "
                                "action in the window; MTTC is empty. Check the stage is used, or map another.")
        by_p: Dict[str, List[CaseMetrics]] = defaultdict(list)
        for m in metrics:
            by_p[m.priority or "UNKNOWN"].append(m)
        out.by_priority = {p: kpis(g) for p, g in sorted(by_p.items())}
        out.by_outcome = dict(Counter(m.outcome or "UNKNOWN" for m in metrics))
        out.by_environment = dict(Counter(m.environment or "UNKNOWN" for m in metrics).most_common())
        closed = [m for m in metrics if m.status == "CLOSED"]
        out.volume = {"created": total, "closed": len(closed), "still_open": total - len(closed),
                      "reopened": sum(1 for m in metrics if m.reopens)}
        actions = Counter(m.closed_action for m in closed)
        auto, manual = actions.get("AUTOMATIC", 0), actions.get("MANUALLY", 0)
        out.automation = {"automatic": auto, "manual": manual,
                          "automation_rate": round(auto / (auto + manual), 3) if auto + manual else None}
        mix = Counter((m.closure_reason, m.root_cause) for m in closed)
        out.closure_mix = [{"reason": r, "root_cause": c, "cases": k} for (r, c), k in mix.most_common(TOP_CLOSURES)]
        other = sum(k for (_, c), k in mix.items() if c.strip().lower() == "other")
        if closed and other / len(closed) > 0.5:
            out.warnings.append(f"{other} of {len(closed)} closed cases use root cause 'Other': closure data "
                                "cannot explain outcomes or drive tuning.")
        breaches = sum(m.sla_breaches for m in metrics)
        out.sla = {"breaches": breaches, "cases_breached": sum(1 for m in metrics if m.sla_breaches)}
        rule_cases: Dict[str, Counter] = defaultdict(Counter)
        for m in metrics:
            for r in set(m.rules):
                rule_cases[r][m.outcome or "UNKNOWN"] += 1
        signals = []
        for rule, cnt in sorted(rule_cases.items(), key=lambda kv: -sum(kv[1].values()))[:TOP_RULES]:
            s = RuleSignal(rule=rule, cases=sum(cnt.values()), true_positive=cnt["TRUE_POSITIVE"], benign=cnt["BENIGN"],
                           false_positive=cnt["FALSE_POSITIVE"], unknown=cnt["UNKNOWN"])
            known = s.true_positive + s.benign + s.false_positive
            s.signal_ratio = round((s.true_positive + s.benign) / known, 3) if known else None
            signals.append(s)
        out.rule_signal = signals
        created = {m.case_id: m.created or 0 for m in metrics}
        g_mtta = [history[c]["first_assign"] - t for c, t in created.items() if history[c]["first_assign"] < BIG]
        g_mttr = [history[c]["last_close"] - t for c, t in created.items() if history[c]["last_close"] > 0]
        out.google_reference = {
            "mtta": stat("MTTA (built-in)", "first ASSIGNEE_CHANGE - case created (native SOAR dashboard definition)", g_mtta, total),
            "mttr": stat("MTTR (built-in)", "last CLOSE_CASE - case created (native SOAR dashboard 'MTTC' definition)", g_mttr, total),
        }
        if total and out.by_outcome.get("UNKNOWN", 0) == total:
            out.warnings.append("No case has a known outcome; true-positive-only figures and rule signal are unavailable.")

    def _workload(self, out: SocMetrics) -> None:
        if not self.list_open_cases:
            return
        try:
            batch = self.list_open_cases()
        except Exception as exc:  # noqa: BLE001 - recorded, never hidden
            out.warnings.append(f"Workload: could not list open cases ({type(exc).__name__}: {exc}).")
            return
        open_cases = list(getattr(batch, "cases", batch))
        total = getattr(batch, "total_count", None)
        counts = Counter(str(getattr(c, "assignee", "") or "unassigned") for c in open_cases)
        out.workload = [{"assignee": a, "open_cases": k} for a, k in counts.most_common()]
        out.volume["open_backlog_all_time"] = total if total is not None else len(open_cases)
        if total is not None and total > len(open_cases):
            out.warnings.append(f"Workload counts cover {len(open_cases)} of {total} open cases (fetch cap).")

    def _sla_definitions(self, out: SocMetrics) -> None:
        try:
            res = self.adapter.list_sla_definitions()
            out.sla["definitions"] = len(res.get("slaDefinitions") or [])
        except Exception as exc:  # noqa: BLE001 - recorded, never hidden
            out.sla["definitions"] = None
            out.warnings.append(f"Could not read SLA definitions ({type(exc).__name__}: {exc}).")
        if out.sla.get("definitions") == 0:
            out.sla["note"] = "No SLA definitions: zero breaches does not mean SLAs are met."


def merge_history(acc: Dict[str, Dict[str, Any]], row: Dict[str, Any]) -> None:
    cid = str(row.get("case_id") or "")
    if not cid:
        return
    cur = acc.get(cid)
    fa = {int(t) for t in row.get("first_action_times") or [] if t}
    if cur is None:
        acc[cid] = {"created": int(row.get("created") or BIG), "first_action_times": fa,
                    "contained": int(row.get("contained") or BIG), "resolved": int(row.get("resolved") or BIG),
                    "first_assign": int(row.get("first_assign") or BIG), "last_close": int(row.get("last_close") or 0),
                    "reopens": int(row.get("reopens") or 0), "sla_breaches": int(row.get("sla_breaches") or 0)}
        return
    for k in ("created", "contained", "resolved", "first_assign"):
        cur[k] = min(cur[k], int(row.get(k) or BIG))
    cur["last_close"] = max(cur["last_close"], int(row.get("last_close") or 0))
    cur["first_action_times"] |= fa
    cur["reopens"] += int(row.get("reopens") or 0)
    cur["sla_breaches"] += int(row.get("sla_breaches") or 0)


def merge_case(acc: Dict[str, Dict[str, Any]], row: Dict[str, Any]) -> None:
    cid = str(row.get("case_id") or "")
    if not cid:
        return
    cur = acc.setdefault(cid, {"first_event": BIG, "first_ingest": BIG})
    cur["created"] = max(int(cur.get("created") or 0), int(row.get("created") or 0))
    cur["first_event"] = min(cur["first_event"], int(row.get("first_event") or BIG))
    cur["first_ingest"] = min(cur["first_ingest"], int(row.get("first_ingest") or BIG))
    for k in ("environment", "priority", "status", "tags", "reason", "root_cause", "closed_action", "rules"):
        vals = [v for v in (row.get(k) or []) if v not in (None, "")]
        cur[k] = list(dict.fromkeys(list(cur.get(k) or []) + vals))


def _tag_outcomes(tags: List[str], defs: MttxDefinitions) -> set:
    mapping = {norm_tag(k): v for k, v in defs.outcome_tags.items()}
    return {mapping[norm_tag(t)] for t in tags if norm_tag(t) in mapping}


def outcome_conflict(tags: List[str], defs: MttxDefinitions) -> bool:
    return len(_tag_outcomes(tags, defs)) > 1


def outcome_of(tags: List[str], closure_reason: str, defs: MttxDefinitions) -> Optional[str]:
    """Outcome from tags (precedence TRUE_POSITIVE > BENIGN > FALSE_POSITIVE), else from closure."""
    found = _tag_outcomes(tags, defs)
    for o in OUTCOMES:
        if o in found:
            return o
    if closure_reason and closure_reason in defs.outcome_from_closure:
        return defs.outcome_from_closure[closure_reason]
    return None
