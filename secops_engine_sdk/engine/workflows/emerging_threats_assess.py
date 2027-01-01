"""``ti.emerging_threats.assess``: which Emerging Threats apply to this tenant, and what next.

1. Candidates, two groups:
   - Matched: collections of any type with IOC matches in this tenant, whatever their age
     (a 2021 campaign matched today still matters). Ranked by when the match was last seen;
     the most recent ``max_collections`` are kept.
   - New: collections **created** in the last ``days`` days that target the given industries
     or regions (or all new ones without a profile), campaigns and reports by default
     (``types`` adds operations). Always assessed: GTI publishes about two campaigns a day.
2. Impact: IOC match counts and affected entities (with UEBA risk).
3. Detected? A case search per matched IOC value and affected-entity indicator. The search
   budget is shared round-robin so every matched collection gets its most telling value
   (the matched IOC) searched before any gets a second one.
4. Coverage: covering curated rule IDs per collection (rules are not resolved here; use
   ``ti.collection.coverage`` for titles and tactics).
5. Verdict (SDK-defined, see ``concept.emerging_threats``), with a one-line reason:

   ACT_NOW      tenant IOC matches, values were searched, and no case was found
   INVESTIGATE  tenant IOC matches and a case exists, or case status could not be checked
   GAP          targets the profile, no matches, no covering rules (campaigns and operations;
                reports publish no coverage and are MONITOR with that reason)
   COVERED      covering rules exist, no matches
   MONITOR      everything else

Read-only. Lookups are bounded and failures are recorded on the item, never hidden.
"""

from __future__ import annotations

import time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Set

from secops_engine_sdk.engine.domain import CaseSearchPrefix, CaseSearchQuery
from secops_engine_sdk.engine.domain.threat_intel import (
    ASSESSMENT_VERDICTS,
    EmergingThreatsAssessment,
    ThreatAssessmentItem,
    ThreatCollection,
)
from secops_engine_sdk.engine.workflows.threat_intel import ThreatIntelWorkflows

DEFAULT_MAX_COLLECTIONS = 40  # matched collections; new ones are not capped by this
DEFAULT_NEW_TYPES = ("campaign", "report")  # operations (~30 a week) are opt-in via types
MAX_COLLECTIONS = 100
DEFAULT_CASE_SEARCHES = 40
MAX_CASE_SEARCHES = 100
WORKERS = 3  # case search is a low-QPS legacy endpoint; keep fan-out small
_ENTITY_KEYS = ("hostname", "ip", "userid", "email_addresses", "asset_id", "mac")


class AssessEmergingThreatsWorkflow:
    def __init__(self, ti: ThreatIntelWorkflows, search_cases_wf: Any):
        self.ti = ti
        self.search_cases_wf = search_cases_wf

    def execute(self, industries: Optional[List[str]] = None, regions: Optional[List[str]] = None,
                days: int = 7, max_collections: int = DEFAULT_MAX_COLLECTIONS,
                include_coverage: bool = True, search_cases: bool = True,
                max_case_searches: int = DEFAULT_CASE_SEARCHES,
                types: Optional[List[str]] = None) -> EmergingThreatsAssessment:
        t0 = time.time()
        cap = max(1, min(int(max_collections), MAX_COLLECTIONS))
        case_budget = max(0, min(int(max_case_searches), MAX_CASE_SEARCHES))
        out = EmergingThreatsAssessment(parameters={"industries": industries or [], "regions": regions or [],
                                                    "days": days, "max_collections": cap,
                                                    "max_case_searches": case_budget,
                                                    "types": list(types) if types else list(DEFAULT_NEW_TYPES)})

        # 1. Candidates: matched (any age, any type) and new profile collections.
        matched = self.ti.list_collections(has_tenant_matches=True, max_results=MAX_COLLECTIONS).collections
        new_types = list(types) if types else list(DEFAULT_NEW_TYPES)
        new: List[ThreatCollection] = []
        if industries:
            new += self.ti.list_collections(types=new_types, industries=industries, created_within_days=days,
                                            max_results=MAX_COLLECTIONS).collections
        if regions:
            new += self.ti.list_collections(types=new_types, regions=regions, created_within_days=days,
                                            max_results=MAX_COLLECTIONS).collections
        if not industries and not regions:
            new = self.ti.list_collections(types=new_types, created_within_days=days,
                                           max_results=MAX_COLLECTIONS).collections
        profile_ids: Set[str] = {c.gti_id for c in new} if (industries or regions) else set()
        matched_ids = {c.gti_id for c in matched}
        new_only: Dict[str, ThreatCollection] = {}
        for c in new:
            if c.gti_id not in matched_ids:
                new_only.setdefault(c.gti_id, c)

        # 2. Impact for every candidate (one metadata call per 200; entity detail for matched only).
        impacts = {i.gti_id: i for i in self.ti.tenant_impact([c.gti_id for c in matched] + list(new_only))}

        def last_seen(c: ThreatCollection) -> float:
            imp = impacts.get(c.gti_id)
            return max((_ts(e.last_detection_time) for e in imp.affected_entities), default=0.0) if imp else 0.0

        ranked = sorted(matched, key=last_seen, reverse=True)
        out.candidates_considered = len(matched) + len(new_only)
        out.notes.append(f"{len(matched)} collection(s) with tenant matches; {len(new_only)} new "
                         f"({', '.join(new_types)}) created in the last {days} day(s) for the profile.")
        if len(ranked) > cap:
            out.truncated = True
            out.notes.append(f"Assessed the {cap} most recently seen of {len(ranked)} matched collections "
                             "(max_collections); new collections are always assessed.")
            ranked = ranked[:cap]
        candidates = ranked + list(new_only.values())

        # 4. Coverage (rule IDs only).
        coverage: Dict[str, Any] = {}
        if include_coverage:
            # Curated coverage is not published for reports (0 of the 40 newest on gus-sdl had
            # rules, against 28 of 40 campaigns), so they are not asked: saves coverage quota.
            scoped = [c for c in candidates if not _is_report(c)]
            with ThreadPoolExecutor(max_workers=WORKERS) as pool:
                for gti, cov in zip(
                    [c.gti_id for c in scoped],
                    pool.map(lambda c: self._coverage(c.gti_id), scoped), strict=True):
                    coverage[gti] = cov

        # Items, then 3. cases for matched items.
        items: List[ThreatAssessmentItem] = []
        for c in candidates:
            imp = impacts.get(c.gti_id)
            cov = coverage.get(c.gti_id)
            item = ThreatAssessmentItem(
                collection=c, verdict="MONITOR", reason="",
                ioc_matches=imp.ioc_matches if imp else 0,
                affected_entities=list(imp.affected_entities) if imp else [],
                covering_rule_ids=[r.rule_id for r in cov.rules] if cov and not isinstance(cov, str) else [],
                targets_profile=c.gti_id in profile_ids,
            )
            if imp and imp.error:
                item.errors.append(f"affected entities: {imp.error}")
            if isinstance(cov, str):
                item.errors.append(f"coverage: {cov}")
            risks = [e.risk_score for e in item.affected_entities if e.risk_score is not None]
            item.max_entity_risk = max(risks) if risks else None
            seen_times = [e.last_detection_time for e in item.affected_entities if e.last_detection_time]
            item.last_seen = max(seen_times) if seen_times else None
            items.append(item)
        matched_items = [i for i in items if i.ioc_matches]
        for item in matched_items:
            item.case_values_total = len(self.case_values(item))
        if search_cases and case_budget:
            self._cases(matched_items, case_budget, out)
        for item in items:
            self._verdict(item, include_coverage, search_cases and bool(case_budget))

        # Verdict, then most recently seen, then match count, risk and collection recency.
        order = {v: n for n, v in enumerate(ASSESSMENT_VERDICTS)}
        items.sort(key=lambda i: (order[i.verdict], -_ts(i.last_seen), -i.ioc_matches,
                                  -(i.max_entity_risk or 0),
                                  -(i.collection.update_time.timestamp() if i.collection.update_time else 0)))
        out.items = items
        out.counts = {v: sum(1 for i in items if i.verdict == v) for v in ASSESSMENT_VERDICTS}
        out.duration_s = round(time.time() - t0, 2)
        return out

    def _coverage(self, gti: str) -> Any:
        try:
            return self.ti.coverage(gti, resolve_rules=False)
        except Exception as exc:  # noqa: BLE001 - recorded on the item, never hidden
            return f"{type(exc).__name__}: {exc}"

    @staticmethod
    def case_values(item: ThreatAssessmentItem) -> List[str]:
        """Values to search cases for, most telling first: matched IOC values, then entity indicators.

        Matched IOC refs look like ``GTI~IOC_TYPE_IP~171.25.193.77``; the value is the last part.
        An ATI rule match case contains the IOC itself, so it is searched before the entity.
        """
        iocs = AssessEmergingThreatsWorkflow.ioc_values(item)
        indicators = [v for ent in item.affected_entities for key in _ENTITY_KEYS for v in ent.indicators.get(key, [])]
        return [v for v in dict.fromkeys(iocs + indicators) if v]

    @staticmethod
    def ioc_values(item: ThreatAssessmentItem) -> List[str]:
        """The matched IOC values on an item's affected entities (``GTI~IOC_TYPE_IP~1.2.3.4`` -> ``1.2.3.4``)."""
        refs = [ref for ent in item.affected_entities for ref in ent.matched_iocs]
        return list(dict.fromkeys(ref.split("~", 2)[-1] if ref.count("~") >= 2 else ref for ref in refs))

    def _cases(self, items: List[ThreatAssessmentItem], budget: int, out: EmergingThreatsAssessment) -> None:
        per_item = [self.case_values(i) for i in items]
        iocs_of = {id(i): set(self.ioc_values(i)) for i in items}
        # Round-robin: each item's first value, then each item's second, and so on.
        plan: Dict[str, List[ThreatAssessmentItem]] = {}
        depth = max((len(v) for v in per_item), default=0)
        for n in range(depth):
            for item, values in zip(items, per_item, strict=True):
                if n >= len(values):
                    continue
                value = values[n]
                if value in plan:
                    plan[value].append(item)
                elif len(plan) < budget:
                    plan[value] = [item]
        total = len({v for values in per_item for v in values})
        if total > len(plan):
            out.notes.append(f"Case search limited to {len(plan)} of {total} values (max_case_searches); "
                             "values were shared round-robin across matched collections.")

        def search(value: str) -> Any:
            try:
                batch = self.search_cases_wf.execute(CaseSearchQuery(query_text=CaseSearchPrefix.ENTITY.apply(value), page_size=20))
                return list(batch.results)
            except Exception as exc:  # noqa: BLE001 - recorded on the item, never hidden
                return exc

        values = list(plan)
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            results = list(pool.map(search, values))
        for value, res in zip(values, results, strict=True):
            for item in plan[value]:
                if isinstance(res, Exception):
                    item.errors.append(f"case search {value}: {type(res).__name__}: {res}")
                    continue
                item.case_values_searched += 1
                known = {c["case_id"] for c in item.cases}
                for case in res:
                    cid = str(getattr(case, "case_id", ""))
                    if cid and cid not in known:
                        known.add(cid)
                        item.cases.append({"case_id": cid, "title": getattr(case, "title", ""),
                                           "is_closed": bool(getattr(case, "is_closed", False)),
                                           "matched_on": value,
                                           "matched_by": "ioc" if value in iocs_of[id(item)] else "entity"})
        for item in items:  # cases holding the matched IOC first: they are about this threat
            item.cases.sort(key=lambda x: (x["matched_by"] != "ioc", x["is_closed"]))

    @staticmethod
    def _verdict(item: ThreatAssessmentItem, coverage_known: bool, cases_checked: bool) -> None:
        c = item.collection
        alias = (c.aliases or [c.gti_id])[0]
        ents = len(item.affected_entities)
        risk = f", max risk {item.max_entity_risk}" if item.max_entity_risk is not None else ""
        seen = f", last seen {item.last_seen}" if item.last_seen else ""
        facts = f"{item.ioc_matches} IOC match(es) on {ents} entit(y/ies){risk}{seen}"
        rules = len(item.covering_rule_ids)
        if item.ioc_matches and not item.cases and item.case_values_searched:
            partial = (f" (searched {item.case_values_searched} of {item.case_values_total} values)"
                       if item.case_values_searched < item.case_values_total else "")
            item.verdict = "ACT_NOW"
            item.reason = f"{facts}; no case found{partial}."
            item.suggested_next_steps = [
                "Open or triage a case for the affected entities; scope them (incident.scope on that case).",
                f"Hunt the campaign (ti.threat_hunt.run with {alias}).",
            ]
        elif item.ioc_matches and not item.cases:
            if not cases_checked:
                why = "case search was not run"
            elif not item.case_values_total:
                why = "the API returned no affected-entity detail to search on"
            elif item.errors:
                why = "every case search failed (see errors)"
            else:
                why = "the case search budget ran out before this collection (raise max_case_searches)"
            item.verdict = "INVESTIGATE"
            item.reason = f"{facts}; case status unknown: {why}."
            item.suggested_next_steps = [
                f"List the matched entities (ti.collections.tenant_impact with {alias}) and search cases for them (case.search).",
                f"Hunt the campaign (ti.threat_hunt.run with {alias}).",
            ]
        elif item.ioc_matches:
            ioc_cases = [x for x in item.cases if x["matched_by"] == "ioc"]
            ent_cases = [x for x in item.cases if x["matched_by"] != "ioc"]

            def _list(cases: List[Dict[str, Any]]) -> str:
                opened = sum(1 for x in cases if not x["is_closed"])
                more = f" and {len(cases) - 5} more" if len(cases) > 5 else ""
                return (f"{', '.join(x['case_id'] for x in cases[:5])}{more}"
                        f" ({str(opened) + ' open' if opened else 'all closed'})")

            item.verdict = "INVESTIGATE"
            if ioc_cases:
                item.reason = f"{facts}; case(s) {_list(ioc_cases)} list the matched IOC as an entity."
            else:
                item.reason = (f"{facts}; no case lists the matched IOC as an entity, but the affected entities appear in "
                               f"case(s) {_list(ent_cases)}; confirm those cover this activity.")
            item.suggested_next_steps = [f"Triage case {x['case_id']} (case.triage)." for x in item.cases[:3] if not x["is_closed"]] \
                or ["Check that the closed case(s) resolved this activity; reopen if not."]
        elif _is_report(c):
            item.verdict = "MONITOR"
            item.reason = ("No tenant matches; curated rule coverage is not published for reports"
                           + ("; targets the given industries or regions." if item.targets_profile else "."))
            item.suggested_next_steps = [
                f"Read the executive summary (ti.collection.get with {alias}).",
                "If it describes behaviour worth detecting, turn it into a detection opportunity (detection.tdo.generate).",
            ] if item.targets_profile else []
        elif item.targets_profile and coverage_known and rules == 0 and not item.errors:
            item.verdict = "GAP"
            item.reason = "Targets the given industries or regions; no tenant matches; no covering curated rules."
            item.suggested_next_steps = [
                "Turn the description into a detection opportunity (detection.tdo.generate).",
                f"Hunt it proactively (ti.threat_hunt.run with {alias}).",
            ]
        elif rules:
            item.verdict = "COVERED"
            item.reason = f"{rules} covering curated rule(s); no tenant matches."
            item.suggested_next_steps = ["Check the covering rules are enabled and alerting (ti.collection.coverage)."]
        else:
            item.verdict = "MONITOR"
            item.reason = ("No tenant matches; " + ("does not target the given profile" if not item.targets_profile
                                                     else "coverage unknown") + ".")



def _ts(iso: Optional[str]) -> float:
    """Epoch seconds for an API timestamp such as ``2026-12-29T17:12:03Z``; 0 when absent or unparseable."""
    if not iso:
        return 0.0
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def _is_report(c: ThreatCollection) -> bool:
    return c.collection_type.upper() == "REPORT" or c.gti_id.lower().startswith("report--")
