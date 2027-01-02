#!/usr/bin/env python3
"""Daily emerging-threats review: the TI analyst's morning brief on top of ``ti.emerging_threats.assess``.

One ``assess`` call, then:
- **Triage buckets** (no state between runs): *new today* (collections published in the last
  ``days`` days), *new sightings* (a tenant IOC match last seen in the last 24 hours) and
  *ongoing* (older matches that still need a case or a closer look).
- **Entities**: matched collections grouped by affected entity, since a few entities usually
  account for most matches; this is what the analyst triages.
- **Hunt window guidance** per collection: from the earlier of the first tenant sighting and the
  publish date, minus a buffer (default 1 day), to now, capped at the 30-day hunt limit. Longer
  spans get one recommended window (the most recent) plus the earlier span it leaves uncovered.
  Dates quoted in the intel text are shown for the analyst to confirm, never applied.
- **Covering rule status**: rule set, precision, enabled and alerting for each curated rule that
  covers a collection. Disabled rules get an "enable" recommendation (a detection engineering
  change); live rules do not look back, so history before enablement needs the hunt (curated
  rules cannot be retrohunted through the API; visible Content Hub logic can be copied into a
  custom rule and retrohunted).
- **Optional actions** (off by default): ``hunt`` starts up to 3 threat hunts for ACT_NOW
  campaigns over the recommended window (each creates a SOAR case; hunts run 1-2 hours and are
  not waited for); ``draft_tdo`` drafts Threat Detection Opportunities for up to 2 GAP
  collections from a short, curated input (title, description, associated tools).

Usage:
    python -m secops_engine_sdk.runbooks.threat_intel.daily_emerging_threats_review --out brief.md
    python -m secops_engine_sdk.runbooks.threat_intel.daily_emerging_threats_review --days 3 \\
        --industry "Financial Services" --hunt --environment "Default Environment"
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

HUNT_MAX_DAYS = 30  # SecOps limit for one hunt window
DEFAULT_BUFFER_DAYS = 1
MAX_HUNTS = 3
MAX_TDOS = 2
TDO_INPUT_CHARS = 1500
VERDICT_ORDER = ("ACT_NOW", "INVESTIGATE", "GAP", "COVERED", "MONITOR")

_MONTHS = ("January|February|March|April|May|June|July|August|September|October|November|December|"
           "Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec")
_DATE_PATTERNS = [
    re.compile(r"\b\d{4}-\d{2}-\d{2}\b"),
    re.compile(rf"\b(?:{_MONTHS})\.? \d{{1,2}}(?:st|nd|rd|th)?,? \d{{4}}\b"),
    re.compile(rf"\b\d{{1,2}} (?:{_MONTHS}) \d{{4}}\b"),
    re.compile(rf"\b(?:early |mid-|late )?(?:{_MONTHS}) \d{{4}}\b"),
    re.compile(r"\b(?:Q[1-4]|H[12]) \d{4}\b"),
]


def _parse(iso: Optional[str]) -> Optional[datetime]:
    if not iso:
        return None
    try:
        dt = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _iso(dt: Optional[datetime]) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if dt else ""


def intel_dates(text: str, limit: int = 6) -> List[str]:
    """Date phrases quoted in intel text, in order of appearance (for the analyst to confirm)."""
    found: List[Tuple[int, str]] = []
    for pat in _DATE_PATTERNS:
        found += [(m.start(), m.group(0)) for m in pat.finditer(text or "")]
    out: List[str] = []
    for _, phrase in sorted(found):
        if not any(phrase in o or o in phrase for o in out):
            out.append(phrase)
    return out[:limit]


# -- data ----------------------------------------------------------------------------------

@dataclass
class HuntWindow:
    start: str
    end: str
    days: float
    basis: str  # what the start is based on
    uncovered_before: str = ""  # earlier evidence the recommended window leaves out
    target_type: str = ""  # campaign, or empty when the collection is not a campaign
    target: str = ""
    note: str = ""


@dataclass
class RuleStatus:
    rule_id: str
    title: str = ""
    rule_set: str = ""
    precision: str = ""
    enabled: Optional[bool] = None
    alerting: Optional[bool] = None
    logic_visible: Optional[bool] = None  # Content Hub shows the YARA-L (copyable to a custom rule)
    recommendation: str = ""


@dataclass
class ReviewItem:
    gti_id: str
    alias: str
    title: str
    collection_type: str
    verdict: str
    reason: str
    bucket: str  # new_today | new_sighting | ongoing | not_matched
    published: str
    last_seen: str
    first_seen: str
    ioc_matches: int
    entities: List[str] = field(default_factory=list)
    max_entity_risk: Optional[int] = None
    cases: List[Dict[str, Any]] = field(default_factory=list)
    hunt: Optional[HuntWindow] = None
    intel_dates: List[str] = field(default_factory=list)
    rules: List[RuleStatus] = field(default_factory=list)
    next_steps: List[str] = field(default_factory=list)
    associations: List[str] = field(default_factory=list)
    description: str = ""


@dataclass
class EntityGroup:
    entity: str
    entity_type: str
    placeholder: str = ""  # why this identity is not a real entity
    max_risk: Optional[int] = None
    first_seen: str = ""
    last_seen: str = ""
    collections: List[str] = field(default_factory=list)  # aliases
    verdicts: Dict[str, int] = field(default_factory=dict)


@dataclass
class DailyReview:
    generated_at: str
    days: int
    parameters: Dict[str, Any]
    counts: Dict[str, int]
    items: List[ReviewItem]
    entities: List[EntityGroup]
    rule_status_checked: bool = False
    hunts: List[Dict[str, Any]] = field(default_factory=list)
    tdos: List[Dict[str, Any]] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    duration_s: float = 0.0


# -- building blocks -----------------------------------------------------------------------

# Identities that are placeholders, not real users or hosts (shown last, flagged). Keys are lowercase.
PLACEHOLDER_ENTITIES = {"windowssid:s-1-0-0": "null SID placeholder", "ip:0.0.0.0": "unspecified address",
                        "ip:127.0.0.1": "loopback address"}


def _entity_label(ent: Any) -> str:
    inds = getattr(ent, "indicators", {}) or {}
    for key in ("hostname", "user", "email", "ip", "asset_id", "mac"):
        vals = inds.get(key) or []
        if vals:
            return f"{key}:{vals[0]}"
    for key, vals in sorted(inds.items()):
        if vals:
            return f"{key}:{vals[0]}"
    return f"{getattr(ent, 'entity_type', 'entity')}:(no indicator)"


def hunt_window(item: Any, now: datetime, buffer_days: int = DEFAULT_BUFFER_DAYS,
                max_days: int = HUNT_MAX_DAYS) -> HuntWindow:
    """Recommended hunt window, capped at ``max_days`` (the hunt limit).

    Matched collections start from the tenant's first sighting (or the last sighting when the
    API gives no first time), minus ``buffer_days``: the tenant's own evidence says when the
    activity reached it, whatever the publish date. Unmatched collections start from the
    publish date. Only tenant evidence older than the cap is reported as uncovered.
    """
    c = item.collection
    firsts = [d for d in (_parse(getattr(e, "first_detection_time", None)) for e in item.affected_entities) if d]
    last = _parse(item.last_seen)
    published = c.create_time if isinstance(c.create_time, datetime) else _parse(str(c.create_time or ""))
    tenant_evidence = False
    if firsts:
        anchor, basis, tenant_evidence = min(firsts), "first tenant sighting", True
    elif last:
        anchor, basis, tenant_evidence = last, "last tenant sighting (no first-sighting time)", True
    elif published:
        anchor, basis = published, "publish date"
    else:
        anchor, basis = now - timedelta(days=7), "no dates available; default 7 days"
    start = anchor - timedelta(days=buffer_days)
    basis = f"{basis} ({_iso(anchor)[:10]}) minus {buffer_days} day(s)"
    uncovered = ""
    if now - start > timedelta(days=max_days):
        if tenant_evidence:
            uncovered = f"{_iso(start)[:10]} to {_iso(now - timedelta(days=max_days))[:10]}"
            basis += f"; capped at the {max_days}-day hunt limit"
        else:
            basis = f"published {_iso(anchor)[:10]}, before the {max_days}-day hunt limit; hunting the last {max_days} days"
        start = now - timedelta(days=max_days)
    ctype = (c.collection_type or "").upper()
    alias = (c.aliases or [c.gti_id])[0]
    if ctype == "CAMPAIGN":
        ttype, target, note = "campaign", alias, ""
    else:
        ttype, target = "", ""
        assoc = ", ".join(getattr(c, "associations", None) or []) or "none listed"
        note = (f"Not a campaign ({ctype.lower() or 'unknown type'}): hunts target campaigns, actors, malware, "
                f"techniques or tools; hunt an associated one instead (associations: {assoc}).")
    return HuntWindow(start=_iso(start), end=_iso(now), days=round((now - start).total_seconds() / 86400, 1),
                      basis=basis, uncovered_before=uncovered, target_type=ttype, target=target, note=note)


def load_rule_catalog(engine: Any) -> Tuple[Dict[str, Dict[str, Any]], List[str]]:
    """Curated rule ID (lowercase) -> rule set, precision, enabled/alerting and logic visibility.

    Content Hub (``featuredContentRules``, about 6,000 rules) is the catalogue: the
    ``curatedRules`` list misses many rules that Emerging Threats cites (201 of 371 on gus-sdl).
    Enabled and alerting come from the rule set deployment for the rule's precision.
    """
    warnings: List[str] = []
    deps = engine.list_curated_rule_set_deployments()
    dep_map = {(d.rule_set_id, str(d.precision).upper()): d for d in deps.deployments}
    catalog: Dict[str, Dict[str, Any]] = {}
    adapter = engine.adapter
    token = None
    while True:
        page = adapter.list_featured_content_rules(page_size=1000, page_token=token)
        for fr in page.get("featuredContentRules", []) or []:
            meta, rset = fr.get("contentMetadata") or {}, fr.get("ruleSet") or {}
            rid = str(meta.get("id") or "").lower()
            if not rid:
                continue
            precision = str((fr.get("curatedRuleContent") or {}).get("precision") or "").upper()
            d = dep_map.get((rset.get("id"), precision))
            catalog[rid] = {"title": meta.get("displayName", ""), "precision": precision,
                            "rule_set_id": rset.get("id", ""),
                            "rule_set": rset.get("displayName") or (getattr(d, "display_name", "") if d else ""),
                            "enabled": getattr(d, "enabled", None) if d else None,
                            "alerting": getattr(d, "alerting", None) if d else None,
                            "logic_visible": not bool(fr.get("ruleTextHidden"))}
        token = page.get("nextPageToken")
        if not token:
            break
    if not catalog:
        warnings.append("Content Hub returned no curated rules; covering rule status is unknown.")
    return catalog, warnings


def rule_status(rule_id: str, catalog: Dict[str, Dict[str, Any]]) -> RuleStatus:
    info = catalog.get(rule_id.lower())
    if not info:
        return RuleStatus(rule_id=rule_id, recommendation="Not in the Content Hub curated rule catalogue; check the rule ID.")
    rs = RuleStatus(rule_id=rule_id, title=info["title"], rule_set=info["rule_set"], precision=info["precision"],
                    enabled=info["enabled"], alerting=info["alerting"], logic_visible=info.get("logic_visible"))
    where = f"rule set '{rs.rule_set or info['rule_set_id']}' ({rs.precision})"
    if rs.enabled is None:
        rs.recommendation = f"No deployment found for {where}; check it in Curated Detections."
    elif not rs.enabled:
        rs.recommendation = (f"Disabled: enable {where} (detection engineering: curated_detections.set_deployment). "
                             "Once enabled it only sees new data; cover history with the hunt.")
    elif not rs.alerting:
        rs.recommendation = (f"Enabled without alerting in {where}: detections are recorded but raise no alert; "
                             "review them or turn alerting on.")
    else:
        rs.recommendation = "Enabled and alerting. Live rules do not look back; history is covered by the hunt."
    if rs.logic_visible is True:
        rs.recommendation += (" Logic is visible in Content Hub: retrohunt it through a disabled custom copy "
                              "(rule.curated_copy.retrohunt).")
    elif rs.logic_visible is False:
        rs.recommendation += " Logic is hidden in Content Hub: no retrohunt path."
    return rs


def _bucket(item: Any, now: datetime, days: int) -> str:
    c = item.collection
    created = c.create_time if isinstance(c.create_time, datetime) else _parse(str(c.create_time or ""))
    if created and created >= now - timedelta(days=days):
        return "new_today"
    if not item.ioc_matches:
        return "not_matched"
    seen = _parse(item.last_seen)
    if seen and seen >= now - timedelta(hours=24):
        return "new_sighting"
    return "ongoing"


# -- review --------------------------------------------------------------------------------

def _resolve_associations(engine: Any, ids: List[str], cache: Dict[str, str], limit: int = 6) -> List[str]:
    """``actor: NAME`` / ``malware: NAME`` labels for association IDs (hunt targets by name)."""
    out = []
    for aid in ids[:limit]:
        if aid not in cache:
            kind = "actor" if aid.startswith("threat-actor--") else "malware" if aid.startswith("malware--") else ""
            try:
                a = engine.get_ioc_association(aid)
                cache[aid] = f"{kind or a.association_type.lower()}: {a.display_name}" if a.display_name else aid
            except Exception as exc:  # noqa: BLE001 - shown as unresolved, never hidden
                cache[aid] = f"{aid} (not resolved: {type(exc).__name__})"
        out.append(cache[aid])
    return out


def build_review(engine: Any, industries: Optional[List[str]] = None, regions: Optional[List[str]] = None,
                 days: int = 1, max_collections: int = 40, max_case_searches: int = 40,
                 buffer_days: int = DEFAULT_BUFFER_DAYS, check_rules: bool = True,
                 now: Optional[datetime] = None) -> DailyReview:
    import time as _time

    t0 = _time.time()
    now = now or datetime.now(timezone.utc)
    assessment = engine.assess_emerging_threats(industries=industries, regions=regions, days=days,
                                                max_collections=max_collections,
                                                max_case_searches=max_case_searches)
    warnings = list(getattr(assessment, "notes", []) or [])
    catalog: Dict[str, Dict[str, Any]] = {}
    checked = False
    if check_rules and any(i.covering_rule_ids for i in assessment.items):
        try:
            catalog, w = load_rule_catalog(engine)
            warnings += w
            checked = True
        except Exception as exc:  # noqa: BLE001 - recorded, never hidden
            warnings.append(f"Covering rule status unavailable ({type(exc).__name__}: {exc}).")

    items: List[ReviewItem] = []
    groups: Dict[str, EntityGroup] = {}
    assoc_cache: Dict[str, str] = {}
    for it in assessment.items:
        c = it.collection
        alias = (c.aliases or [c.gti_id])[0]
        firsts = sorted(x for x in (getattr(e, "first_detection_time", None) for e in it.affected_entities) if x)
        created = c.create_time if isinstance(c.create_time, datetime) else _parse(str(c.create_time or ""))
        ri = ReviewItem(
            gti_id=c.gti_id, alias=alias, title=c.display_name, collection_type=c.collection_type,
            verdict=it.verdict, reason=it.reason, bucket=_bucket(it, now, days), published=_iso(created),
            last_seen=it.last_seen or "", first_seen=firsts[0] if firsts else "", ioc_matches=it.ioc_matches,
            entities=[_entity_label(e) for e in it.affected_entities], max_entity_risk=it.max_entity_risk,
            cases=list(it.cases), intel_dates=intel_dates(c.description), next_steps=list(it.suggested_next_steps),
            associations=list(c.associations or []), description=c.description or "",
        )
        if it.verdict in ("ACT_NOW", "INVESTIGATE", "GAP"):
            ri.hunt = hunt_window(it, now, buffer_days)
            if not ri.hunt.target_type:
                names = _resolve_associations(engine, ri.associations, assoc_cache) if ri.associations else []
                ri.hunt.note = (f"Not a campaign ({(c.collection_type or 'unknown').lower()}): hunt an associated "
                                f"actor or malware instead: {'; '.join(names) or 'none listed'} "
                                f"(ti.threat_hunt.run with target_type actor or malware and the name).")
                ri.next_steps = [s for s in ri.next_steps if "Hunt the campaign" not in s] + [
                    "Hunt an associated actor or malware (see the hunt line)."]
        if checked:
            ri.rules = [rule_status(r, catalog) for r in it.covering_rule_ids]
        items.append(ri)
        for ent in it.affected_entities:
            label = _entity_label(ent)
            g = groups.setdefault(label, EntityGroup(entity=label, entity_type=getattr(ent, "entity_type", ""),
                                                     placeholder=PLACEHOLDER_ENTITIES.get(label.lower(), "")))
            risk = getattr(ent, "risk_score", None)
            if risk is not None and (g.max_risk is None or risk > g.max_risk):
                g.max_risk = risk
            f, last = getattr(ent, "first_detection_time", None) or "", getattr(ent, "last_detection_time", None) or ""
            if f and (not g.first_seen or f < g.first_seen):
                g.first_seen = f
            if last and last > g.last_seen:
                g.last_seen = last
            if alias not in g.collections:
                g.collections.append(alias)
                g.verdicts[it.verdict] = g.verdicts.get(it.verdict, 0) + 1

    order = {v: i for i, v in enumerate(VERDICT_ORDER)}
    items.sort(key=lambda x: (order.get(x.verdict, 9), x.last_seen == "", -(_parse(x.last_seen) or now).timestamp()))
    entity_list = sorted(groups.values(), key=lambda g: (bool(g.placeholder), -len(g.collections), -(g.max_risk or 0)))
    counts = {v: sum(1 for i in items if i.verdict == v) for v in VERDICT_ORDER}
    counts.update({b: sum(1 for i in items if i.bucket == b)
                   for b in ("new_today", "new_sighting", "ongoing", "not_matched")})
    return DailyReview(generated_at=_iso(now), days=days,
                       parameters={"industries": industries or [], "regions": regions or [],
                                   "max_collections": max_collections, "buffer_days": buffer_days},
                       counts=counts, items=items, entities=entity_list, rule_status_checked=checked,
                       warnings=warnings, duration_s=round(_time.time() - t0, 1))


# -- actions -------------------------------------------------------------------------------

def start_hunts(engine: Any, review: DailyReview, environment: str = "Default Environment",
                max_hunts: int = MAX_HUNTS, aliases: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    """Starts hunts for ACT_NOW campaigns (or the given ``aliases``) over each recommended window."""
    if max_hunts > MAX_HUNTS:
        raise ValueError(f"At most {MAX_HUNTS} hunts per review; each creates a SOAR case.")
    picks = [i for i in review.items if i.hunt and i.hunt.target_type == "campaign"
             and (i.alias in aliases if aliases else i.verdict == "ACT_NOW")][:max_hunts]
    started = []
    for i in picks:
        assert i.hunt is not None
        rec: Dict[str, Any] = {"alias": i.alias, "window": [i.hunt.start, i.hunt.end]}
        try:
            run = engine.run_threat_hunt("campaign", i.alias, environment=environment,
                                         start_time=_parse(i.hunt.start), end_time=_parse(i.hunt.end), confirm=True)
            rec.update({"operation": run.operation, "case_id": run.case_id, "state": run.state})
        except Exception as exc:  # noqa: BLE001 - reported per hunt, never hidden
            rec["error"] = f"{type(exc).__name__}: {exc}"
        started.append(rec)
    review.hunts = started
    return started


def tdo_input(item: ReviewItem) -> str:
    """A short, curated threat description: title, description and associated tools (bounded)."""
    tools = ", ".join(item.associations[:10])
    text = f"{item.title}. {item.description}".strip()
    if tools:
        text += f" Associated: {tools}."
    return text[:TDO_INPUT_CHARS]


def draft_tdos(engine: Any, review: DailyReview, max_tdos: int = MAX_TDOS,
               aliases: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    """Drafts TDOs for GAP collections (or the given ``aliases``); LLM output to review."""
    if max_tdos > MAX_TDOS:
        raise ValueError(f"At most {MAX_TDOS} TDO drafts per review; large inputs take a long time.")
    picks = [i for i in review.items if (i.alias in aliases if aliases else i.verdict == "GAP")][:max_tdos]
    out = []
    for i in picks:
        rec: Dict[str, Any] = {"alias": i.alias, "verdict": i.verdict, "input_chars": len(tdo_input(i))}
        try:
            res = engine.generate_threat_detection_opportunities(tdo_input(i))
            rec["tdos"] = [{"id": t.id, "summary": t.summary, "techniques": t.techniques, "log_types": t.log_types,
                            "log_type_ingestion": getattr(t, "log_type_ingestion", None)} for t in res.tdos]
            rec["seconds"] = res.seconds
            rec["warnings"] = res.warnings
        except Exception as exc:  # noqa: BLE001 - reported per draft, never hidden
            rec["error"] = f"{type(exc).__name__}: {exc}"
        out.append(rec)
    review.tdos = out
    return out


# -- markdown ------------------------------------------------------------------------------

_BUCKET_TITLES = {"new_today": "New today", "new_sighting": "New sightings (last 24 hours)",
                  "ongoing": "Ongoing (older matches)", "not_matched": "Not matched"}


def _rules_line(item: ReviewItem) -> str:
    if not item.rules:
        return ""
    on = sum(1 for r in item.rules if r.enabled)
    alert = sum(1 for r in item.rules if r.enabled and r.alerting)
    vis = sum(1 for r in item.rules if r.logic_visible)
    return f"{len(item.rules)} covering rules: {on} enabled, {alert} alerting, {vis} with visible logic"


def _mark(label: str) -> str:
    why = PLACEHOLDER_ENTITIES.get(label.lower())
    return f"{label} ({why})" if why else label


def render_markdown(review: DailyReview) -> str:
    c = review.counts
    lines = [f"# Emerging threats daily review: {review.generated_at[:10]}", "",
             f"- Generated {review.generated_at}; new collections from the last {review.days} day(s)"
             + (f"; profile: {', '.join(review.parameters['industries'] + review.parameters['regions'])}"
                if review.parameters["industries"] or review.parameters["regions"] else "; no industry or region profile"),
             "- Verdicts: " + ", ".join(f"{v} {c.get(v, 0)}" for v in VERDICT_ORDER),
             f"- New today {c.get('new_today', 0)}, new sightings {c.get('new_sighting', 0)}, "
             f"ongoing {c.get('ongoing', 0)}",
             "- Verdicts are SDK-defined (see concept.emerging_threats), not API fields."]
    if not (review.parameters["industries"] or review.parameters["regions"]):
        lines.append("- No profile given: GAP needs an industry or region profile (--industry, --region), so "
                     "unmatched collections without covering rules show as MONITOR.")
    lines.append("")
    if review.entities:
        lines += ["## Affected entities", "",
                  "Entities behind the matches; cases are listed per collection below (the API does not link "
                  "cases to a single entity).", "",
                  "| Entity | Risk | Collections | Verdicts | First seen | Last seen |", "|---|---|---|---|---|---|"]
        real = [g for g in review.entities if not g.placeholder]
        for g in real[:15]:
            label = f"{g.entity} ({g.placeholder})" if g.placeholder else g.entity
            lines.append(f"| {label} | {g.max_risk if g.max_risk is not None else 'n/a'} | {len(g.collections)} | "
                         + ", ".join(f"{k} {v}" for k, v in sorted(g.verdicts.items()))
                         + f" | {g.first_seen[:19] or 'n/a'} | {g.last_seen[:19] or 'n/a'} |")
        if len(real) > 15:
            lines.append(f"\n{len(real) - 15} more entities in the JSON output.")
        placeholders = [g for g in review.entities if g.placeholder]
        if placeholders:
            lines.append("\nPlaceholder identities (not real users or hosts; the match is on a default value): "
                         + "; ".join(f"{g.entity} ({g.placeholder}) in {len(g.collections)} collection(s)"
                                     for g in placeholders) + ".")
        lines.append("")
    for bucket in ("new_sighting", "new_today", "ongoing", "not_matched"):
        group = [i for i in review.items if i.bucket == bucket]
        if not group:
            continue
        lines += [f"## {_BUCKET_TITLES[bucket]} ({len(group)})", ""]
        thin = [i for i in group if i.verdict == "INVESTIGATE" and i.ioc_matches and not i.entities and not i.cases]
        detailed = [i for i in group if i.verdict in ("ACT_NOW", "GAP")] + \
                   [i for i in group if i.verdict == "INVESTIGATE" and i not in thin][:5]
        for i in detailed:
            lines += [f"### {i.verdict}: {i.alias} {i.title}", "", f"- {i.reason}",
                      f"- Entities: {', '.join(_mark(x) for x in i.entities[:5]) or 'none'}"
                      + (f" +{len(i.entities) - 5}" if len(i.entities) > 5 else "")]
            if i.hunt:
                h = i.hunt
                if h.target_type:
                    lines.append(f"- Hunt: `{h.target_type}` {h.target}, {h.start[:10]} to {h.end[:10]} ({h.days} days; {h.basis})")
                else:
                    lines.append(f"- Hunt: {h.note}")
                if h.uncovered_before:
                    lines.append(f"- Earlier evidence outside the window: {h.uncovered_before} (a second hunt or UDM search)")
            if i.intel_dates:
                lines.append(f"- Dates in the intel (confirm before use): {'; '.join(i.intel_dates)}")
            if i.rules:
                lines.append(f"- {_rules_line(i)}")
                for r in [r for r in i.rules if not r.enabled or not r.alerting][:5]:
                    lines.append(f"  - {r.title or r.rule_id}: {r.recommendation}")
            lines += [f"- Next: {s}" for s in i.next_steps[:3]] + [""]
        rest = [i for i in group if i not in detailed and i not in thin]
        if thin:
            lines += [f"- {len(thin)} collection(s) matched an IOC but the API returned no affected-entity detail, "
                      "so no case could be checked: " + ", ".join(i.alias for i in thin) + ". Look these up with "
                      "ti.collections.tenant_impact if they matter.", ""]
        if rest:
            lines += ["| Verdict | Collection | Reason |", "|---|---|---|"]
            lines += [f"| {i.verdict} | {i.alias} {i.title[:60]} | {i.reason[:140]}"
                      + (f" {_rules_line(i)}." if i.rules else "") + " |" for i in rest]
            lines.append("")
    if review.hunts:
        lines += ["## Hunts started", ""]
        lines += [f"- {h['alias']}: " + (f"operation {h.get('operation', '')}, case {h.get('case_id')}, "
                                         f"window {h['window'][0][:10]} to {h['window'][1][:10]}"
                                         if "error" not in h else f"failed: {h['error']}") for h in review.hunts]
        lines += ["", "Hunts run 1 to 2 hours; check them with ti.threat_hunt.get.", ""]
    if review.tdos:
        lines += ["## Draft detection opportunities (LLM output: review before use)", ""]
        for t in review.tdos:
            if "error" in t:
                lines.append(f"- {t['alias']}: failed: {t['error']}")
                continue
            lines.append(f"- {t['alias']} ({t['verdict']}, {t['input_chars']} chars in, {t.get('seconds')} s): "
                         f"{len(t['tdos'])} TDO(s)")
            lines += [f"  - {x['id']}: {x['summary'][:160]} ({', '.join(x['techniques'][:4])})" for x in t["tdos"]]
        lines.append("")
    if review.warnings:
        lines += ["## Warnings", ""] + [f"- {w}" for w in review.warnings] + [""]
    if not review.rule_status_checked:
        lines += ["Covering rule status was not checked.", ""]
    return "\n".join(lines)


# -- CLI -----------------------------------------------------------------------------------

def main(argv: Optional[Iterable[str]] = None, engine_factory: Optional[Callable[[], Any]] = None) -> int:
    ap = argparse.ArgumentParser(description="Daily emerging-threats review (ti.emerging_threats.assess brief).")
    ap.add_argument("--days", type=int, default=1, help="New collections from the last N days (default 1; 3 on Mondays)")
    ap.add_argument("--industry", action="append", dest="industries", help="Industry profile (repeatable)")
    ap.add_argument("--region", action="append", dest="regions", help="Region profile (repeatable)")
    ap.add_argument("--max-collections", type=int, default=40)
    ap.add_argument("--buffer-days", type=int, default=DEFAULT_BUFFER_DAYS)
    ap.add_argument("--no-rule-status", action="store_true", help="Skip the covering rule status check")
    ap.add_argument("--hunt", action="store_true", help=f"Start hunts for up to {MAX_HUNTS} ACT_NOW campaigns")
    ap.add_argument("--hunt-alias", action="append", help="Hunt these campaign aliases instead of ACT_NOW ones")
    ap.add_argument("--environment", default="Default Environment", help="SOAR environment for hunt cases")
    ap.add_argument("--draft-tdo", action="store_true", help=f"Draft TDOs for up to {MAX_TDOS} GAP collections")
    ap.add_argument("--tdo-alias", action="append", help="Draft TDOs for these aliases instead of GAP ones")
    ap.add_argument("--out", help="Write the Markdown brief here (default stdout)")
    ap.add_argument("--json", dest="json_out", help="Also write the full review as JSON here")
    args = ap.parse_args(list(argv) if argv is not None else None)

    if engine_factory is None:
        from secops_engine_sdk.engine.facade import SecOpsEngine
        engine_factory = SecOpsEngine
    engine = engine_factory()
    review = build_review(engine, industries=args.industries, regions=args.regions, days=args.days,
                          max_collections=args.max_collections, buffer_days=args.buffer_days,
                          check_rules=not args.no_rule_status)
    if args.hunt or args.hunt_alias:
        start_hunts(engine, review, environment=args.environment, aliases=args.hunt_alias)
    if args.draft_tdo or args.tdo_alias:
        draft_tdos(engine, review, aliases=args.tdo_alias)
    md = render_markdown(review)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(md)
        print(f"Brief written to {args.out}", file=sys.stderr)
    else:
        print(md)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(asdict(review), fh, indent=2, default=str)
    return 0


if __name__ == "__main__":
    sys.exit(main())
