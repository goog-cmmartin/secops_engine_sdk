"""Emerging Threats workflows: GTI threat collections, tenant impact, coverage and IOCs.

Verified live (gus-sdl, 2027-01-01) and encoded here:
- The list API silently ignores filters it does not understand and returns unfiltered
  results (quoted booleans, ``display_name:"x"``, ``update_time >``). Filters are therefore
  built only from the tenant's filter set: string values quoted, booleans unquoted, free
  text as a quoted literal. Recency is checked client-side.
- ``pageSize`` is capped at 40; ``fetchIocMatchMetadata`` takes 200 IDs per call.
- Coverage is filtered by the bare GTI ID, quoted.
- ``iocs:find`` does not return results in request order; results are matched by value.
"""

from __future__ import annotations

import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from secops_engine_sdk.engine.domain.threat_intel import (
    AffectedEntity,
    CollectionCoverage,
    CollectionTenantImpact,
    CoverageRule,
    IocAssociation,
    IocFindResult,
    IocRecord,
    ThreatCollection,
    ThreatCollectionBatch,
    ThreatCollectionFilter,
)

PAGE_SIZE = 40
MAX_LIST_RESULTS = 600
MATCH_BATCH = 200
IOC_FIND_BATCH = 1000
DETAIL_WORKERS = 3
MAX_COVERAGE_RULES = 50
# GTI IDs: "<type>--<id>" (campaign--<uuid>, report--26-10023259, ...) or a bare UUID.
_GTI_ID_RE = re.compile(r"^([a-z][a-z-]*--[A-Za-z0-9._-]+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$", re.IGNORECASE)

# Parameter -> filter-set key (verified against the tenant's threatCollectionFilterSet).
FILTER_PARAMS = {
    "types": "collection_type",
    "industries": "targeted_industry",
    "regions": "targeted_region",
    "source_regions": "source_region",
    "actors": "threat_actor",
    "malware": "malware_family",
    "tools": "software_toolkit",
}


def _ts(v: Any) -> Optional[datetime]:
    if not v or not isinstance(v, str):
        return None
    try:
        return datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None


def _literal(v: str) -> str:
    return v.replace("\\", "\\\\").replace('"', '\\"')


def parse_collection(raw: Dict[str, Any]) -> ThreatCollection:
    name = str(raw.get("name", ""))
    return ThreatCollection(
        gti_id=name.rsplit("/", 1)[-1],
        name=name,
        display_name=str(raw.get("displayName", "")),
        # Operations carry no threatCollectionType (verified live: every item under a
        # collection_type:"operation" filter lacked it; every campaign and report had it).
        collection_type=str(raw.get("threatCollectionType") or "OPERATION"),
        description=str(raw.get("description", "")),
        aliases=list(raw.get("altNames") or []),
        targeted_industries=list(raw.get("targetedIndustries") or []),
        targeted_regions=list(raw.get("targetedRegions") or []),
        associations=[str(a).rsplit("/", 1)[-1] for a in raw.get("associations") or []],
        create_time=_ts(raw.get("createTime")),
        update_time=_ts(raw.get("updateTime")),
        executive_summary=str(raw.get("executiveSummary", "")),
        content=str(raw.get("content", "")),
        raw={k: v for k, v in raw.items() if k != "content"},
    )


def detect_ioc_value_type(value: str) -> Optional[str]:
    """FieldAndValue type accepted by iocs:find, or None if unsupported."""
    v = value.strip()
    if re.fullmatch(r"[0-9a-fA-F]{32}", v):
        return "HASH_MD5"
    if re.fullmatch(r"[0-9a-fA-F]{40}", v):
        return "HASH_SHA1"
    if re.fullmatch(r"[0-9a-fA-F]{64}", v):
        return "HASH_SHA256"
    try:
        ipaddress.ip_address(v)
        return "RESOLVED_IP_ADDRESS"
    except ValueError:
        pass
    if _DOMAIN_RE.match(v):
        return "DOMAIN_NAME"
    return None


def parse_ioc(raw: Dict[str, Any]) -> IocRecord:
    indicator = raw.get("artifactIndicator") or {}
    value = next((str(v) for v in indicator.values() if isinstance(v, str)), str(raw.get("displayName", "")))
    return IocRecord(
        value=value,
        ioc_type=str(raw.get("iocType", "")),
        name=str(raw.get("name", "")).rsplit("/", 1)[-1],
        source_feed=str(raw.get("sourceFeed", "")),
        associations=list(raw.get("associations") or []),
        discovery_time=raw.get("discoveryTime"),
        last_update_time=raw.get("lastUpdateTime"),
        raw=raw,
    )


class ThreatIntelWorkflows:
    """Reads for Emerging Threats; ``get_curated_rule`` resolves covering rules."""

    def __init__(self, adapter: Any, get_curated_rule: Optional[Callable[[str], Any]] = None):
        self.adapter = adapter
        self.get_curated_rule = get_curated_rule
        self._filters: Optional[List[ThreatCollectionFilter]] = None

    # -- filters --------------------------------------------------------------

    def filters(self, refresh: bool = False) -> List[ThreatCollectionFilter]:
        if self._filters is not None and not refresh:
            return self._filters
        raw = self.adapter.get_threat_collection_filter_set()
        out: List[ThreatCollectionFilter] = []
        for f in raw.get("filters") or []:
            values: List[Dict[str, str]] = []
            key = ""
            stack: List[Dict[str, Any]] = list(f.get("options") or [])
            while stack:  # options can nest (regions within regions)
                o = stack.pop(0)
                key = key or str(o.get("filterKey", ""))
                values.append({"value": str(o.get("value", "")), "display_name": str(o.get("displayName", ""))})
                stack.extend(o.get("options") or [])
            out.append(ThreatCollectionFilter(display_name=str(f.get("displayName", "")), key=key, values=values))
        self._filters = out
        return out

    def build_filter(self, text: Optional[str] = None, has_tenant_matches: Optional[bool] = None,
                     **criteria: Optional[List[str]]) -> str:
        """Filter string from typed criteria. Unknown values raise instead of being ignored."""
        by_key = {f.key: f for f in self.filters()}
        clauses: List[str] = []
        for param, values in criteria.items():
            if not values:
                continue
            key = FILTER_PARAMS.get(param)
            if key is None:
                raise ValueError(f"Unknown criterion {param!r}; use one of {sorted(FILTER_PARAMS)}.")
            spec = by_key.get(key)
            if spec is None:
                raise ValueError(f"This tenant's filter set has no {key!r} filter.")
            known = {v["value"].lower(): v["value"] for v in spec.values}
            known.update({v["display_name"].lower(): v["value"] for v in spec.values})
            resolved = []
            for raw_val in [values] if isinstance(values, str) else values:
                val = known.get(str(raw_val).strip().lower())
                if val is None:
                    raise ValueError(f"{raw_val!r} is not a valid {spec.display_name} value "
                                     f"(see ti.collections.filters).")
                resolved.append(f'{key}:"{_literal(val)}"')
            clauses.append(resolved[0] if len(resolved) == 1 else "(" + " OR ".join(resolved) + ")")
        if has_tenant_matches:
            clauses.append("has_ioc_matches:true")  # unquoted: a quoted boolean is silently ignored
        if text:
            clauses.append(f'"{_literal(text.strip())}"')
        return " AND ".join(clauses)

    # -- collections ----------------------------------------------------------

    def list_collections(self, max_results: int = PAGE_SIZE, created_within_days: Optional[int] = None,
                         text: Optional[str] = None, has_tenant_matches: Optional[bool] = None,
                         **criteria: Optional[List[str]]) -> ThreatCollectionBatch:
        """Collections, newest created first, optionally only those created in the last N days.

        Verified live (2027-01-01): results always come back in ``create_time`` descending
        order, whatever the filter, and ``orderBy`` is silently ignored, so the listing stops
        at the first collection older than the cutoff. ``update_time`` is not used: about half
        the catalogue is updated every week, so it does not mean "new".

        Without ``types``, every collection type in the tenant's filter set is requested
        explicitly, because an empty filter returns campaigns only.
        """
        cap = max(1, min(int(max_results), MAX_LIST_RESULTS))
        if not criteria.get("types"):
            criteria["types"] = self.collection_types()
        flt = self.build_filter(text=text, has_tenant_matches=has_tenant_matches, **criteria)
        cutoff = datetime.now(timezone.utc) - timedelta(days=created_within_days) if created_within_days else None
        out: List[ThreatCollection] = []
        token: Optional[str] = None
        pages = 0
        truncated = False
        while True:
            res = self.adapter.list_threat_collections(page_size=PAGE_SIZE, page_token=token, filter_str=flt or None)
            pages += 1
            stop = False
            for raw in res.get("threatCollections") or []:
                c = parse_collection(raw)
                if cutoff and c.create_time and c.create_time < cutoff:
                    stop = True  # newest created first: the rest is older
                    break
                out.append(c)
                if len(out) >= cap:
                    break
            token = res.get("nextPageToken")
            if len(out) >= cap:
                truncated = bool(token) or len(out) > cap
                break
            if stop or not token:
                break
        return ThreatCollectionBatch(collections=out[:cap], filter_used=flt, truncated=truncated,
                                     provenance={"pages": pages, "created_within_days": created_within_days})

    def collection_types(self) -> List[str]:
        """Collection type values offered by the tenant's filter set (campaign, report, operation)."""
        spec = next((f for f in self.filters() if f.key == FILTER_PARAMS["types"]), None)
        return [v["value"] for v in spec.values] if spec else []

    def resolve_id(self, ref: str) -> str:
        """GTI ID for a GTI ID, resource name or alias (for example CAMP.26.273)."""
        r = str(ref).strip()
        tail = r.rsplit("/", 1)[-1]
        if _GTI_ID_RE.match(tail):
            return tail
        res = self.adapter.list_threat_collections(page_size=PAGE_SIZE, filter_str=f'"{_literal(r)}"')
        for raw in res.get("threatCollections") or []:
            c = parse_collection(raw)
            if r.lower() in (a.lower() for a in c.aliases) or r.lower() == c.display_name.lower():
                return c.gti_id
        raise ValueError(f"No threat collection with ID, alias or name {ref!r}.")

    def get(self, ref: str, include_content: bool = False) -> ThreatCollection:
        c = parse_collection(self.adapter.get_threat_collection(self.resolve_id(ref)))
        if not include_content:
            c.content = ""
        return c

    def tenant_impact(self, refs: List[str], max_entities: int = 1000) -> List[CollectionTenantImpact]:
        ids = [self.resolve_id(r) for r in refs]
        counts: Dict[str, int] = {}
        for i in range(0, len(ids), MATCH_BATCH):
            res = self.adapter.fetch_ioc_match_metadata(ids[i:i + MATCH_BATCH])
            for m in res.get("iocMatchMetadata") or []:
                counts[str(m.get("threatCollection"))] = int(m.get("iocMatchesCount") or 0)
        impacts = [CollectionTenantImpact(gti_id=g, ioc_matches=counts.get(g, 0)) for g in ids]
        matched = [imp for imp in impacts if imp.ioc_matches]
        with ThreadPoolExecutor(max_workers=DETAIL_WORKERS) as pool:
            list(pool.map(lambda imp: self._entities(imp, max_entities), matched))
        return impacts

    def _entities(self, imp: CollectionTenantImpact, max_entities: int) -> None:
        token: Optional[str] = None
        try:
            while len(imp.affected_entities) < max_entities:
                res = self.adapter.fetch_threat_collection_entity_metadata(imp.gti_id, page_token=token)
                imp.entities_total = res.get("totalSize", imp.entities_total)
                for item in res.get("entityMetadata") or []:
                    imp.affected_entities.append(self._affected(item))
                token = res.get("nextPageToken")
                if not token:
                    break
        except Exception as exc:  # noqa: BLE001 - recorded per collection, never hidden
            imp.error = f"{type(exc).__name__}: {exc}"

    @staticmethod
    def _affected(item: Dict[str, Any]) -> AffectedEntity:
        outer = item.get("entity") or {}
        body = outer.get("entity") or {}
        meta = outer.get("metadata") or {}
        risk = outer.get("riskScore") if isinstance(outer.get("riskScore"), dict) else {}
        indicators: Dict[str, List[str]] = {}
        for node_key in ("asset", "user"):
            node = body.get(node_key) or {}
            for k, v in node.items():
                if isinstance(v, (str, list)) and v:
                    indicators.setdefault(k, []).extend(v if isinstance(v, list) else [v])
        labels = ((meta.get("eventMetadata") or {}).get("baseLabels") or {}).get("logTypes") or []
        return AffectedEntity(
            entity_type=str(meta.get("entityType", "")),
            indicators={k: sorted(set(map(str, v))) for k, v in indicators.items()},
            risk_score=risk.get("riskScore"),
            detections_count=risk.get("detectionsCount"),
            first_detection_time=risk.get("firstDetectionTime"),
            last_detection_time=risk.get("lastDetectionTime"),
            risk_detail_uri=risk.get("detailUri"),
            matched_iocs=[str(r.get("ioc", "")).rsplit("/", 1)[-1] for r in item.get("references") or [] if r.get("ioc")],
            log_types=list(labels),
        )

    def coverage(self, ref: str, resolve_rules: bool = True) -> CollectionCoverage:
        gti = self.resolve_id(ref)
        out = CollectionCoverage(gti_id=gti)
        token: Optional[str] = None
        rule_ids: List[str] = []
        while True:
            res = self.adapter.list_coverage_details(gti, page_token=token)
            rule_ids += [str(c.get("rule", "")).rsplit("/", 1)[-1] for c in res.get("coverageDetails") or []]
            token = res.get("nextPageToken")
            if not token:
                break
        rule_ids = list(dict.fromkeys(r for r in rule_ids if r))
        if len(rule_ids) > MAX_COVERAGE_RULES:
            out.error = f"{len(rule_ids)} covering rules; details resolved for the first {MAX_COVERAGE_RULES}."
        out.rules = [CoverageRule(rule_id=r) for r in rule_ids]
        if resolve_rules and self.get_curated_rule:
            with ThreadPoolExecutor(max_workers=DETAIL_WORKERS) as pool:
                list(pool.map(self._resolve_rule, out.rules[:MAX_COVERAGE_RULES]))
        return out

    def _resolve_rule(self, rule: CoverageRule) -> None:
        try:
            detail = self.get_curated_rule(rule.rule_id) if self.get_curated_rule else None
        except Exception as exc:  # noqa: BLE001 - recorded per rule, never hidden
            rule.error = f"{type(exc).__name__}: {exc}"
            return
        if detail is None:
            return
        summary = getattr(detail, "rule", None)
        rule.title = str(getattr(summary, "title", "") or "")
        rule.severity = str(getattr(summary, "severity", "") or "")
        rule.tactics = [t.display_name for t in getattr(detail, "tactics", []) or []]
        rule.techniques = [f"{t.id} {t.display_name}".strip() for t in getattr(detail, "techniques", []) or []]

    # -- IOCs and associations ------------------------------------------------

    def find_iocs(self, values: List[str]) -> IocFindResult:
        out = IocFindResult()
        typed: List[Tuple[str, str]] = []
        for v in dict.fromkeys(str(x).strip() for x in values if str(x).strip()):
            vt = detect_ioc_value_type(v)
            if vt is None:
                out.unsupported[v] = "not an MD5, SHA1, SHA256, IP address or domain"
            else:
                typed.append((v, vt))
        for i in range(0, len(typed), IOC_FIND_BATCH):
            batch = typed[i:i + IOC_FIND_BATCH]
            res = self.adapter.find_iocs([{"value": v, "valueType": t} for v, t in batch])
            by_value: Dict[str, IocRecord] = {}
            for raw in res.get("iocs") or []:
                if raw.get("name") or raw.get("artifactIndicator"):
                    rec = parse_ioc(raw)
                    by_value[rec.value.lower()] = rec
            for v, _t in batch:
                rec = by_value.get(v.lower())
                if rec is None:
                    out.not_found.append(v)
                else:
                    out.found[v] = rec
        return out

    def get_ioc(self, ioc_id: str) -> IocRecord:
        return parse_ioc(self.adapter.get_ioc(str(ioc_id).strip().rsplit("/", 1)[-1]))

    def get_association(self, association_id: str) -> IocAssociation:
        raw = self.adapter.get_ioc_association(str(association_id).strip().rsplit("/", 1)[-1])
        return IocAssociation(association_id=str(raw.get("id", association_id)),
                              association_type=str(raw.get("type", "")),
                              display_name=str(raw.get("threatDisplayName") or raw.get("displayName") or ""),
                              description=str(raw.get("description", "")), raw=raw)

    def related(self, collection_type: str = "CAMPAIGN", ioc: Optional[str] = None,
                association: Optional[str] = None, collection: Optional[str] = None,
                max_results: int = PAGE_SIZE) -> ThreatCollectionBatch:
        ctype = collection_type.strip().upper()
        if ctype not in ("CAMPAIGN", "REPORT"):
            raise ValueError("collection_type must be CAMPAIGN or REPORT.")
        res = self.adapter.fetch_related_threat_collections(
            ctype, ioc=ioc.rsplit("/", 1)[-1] if ioc else None,
            ioc_association=association.rsplit("/", 1)[-1] if association else None,
            threat_collection=self.resolve_id(collection) if collection else None,
            page_size=max_results)
        cols = [parse_collection(r) for r in res.get("threatCollections") or []]
        return ThreatCollectionBatch(collections=cols, truncated=bool(res.get("nextPageToken")),
                                     provenance={"total_size": res.get("totalSize")})
