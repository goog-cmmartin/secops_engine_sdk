"""Offline tests for ti.emerging_threats.assess, using shapes seen live on gus-sdl (2027-01-01)."""

import unittest
from types import SimpleNamespace
from typing import Dict, List
from unittest.mock import MagicMock

from secops_engine_sdk.engine.domain.threat_intel import (
    AffectedEntity,
    CollectionCoverage,
    CollectionTenantImpact,
    CoverageRule,
    ThreatCollection,
    ThreatCollectionBatch,
)
from secops_engine_sdk.engine.workflows.emerging_threats_assess import AssessEmergingThreatsWorkflow
from secops_engine_sdk.engine.workflows.threat_intel import ThreatIntelWorkflows


def _col(n: int, alias: str = "") -> ThreatCollection:
    gti = f"campaign--{n:08d}-0000-0000-0000-000000000000"
    return ThreatCollection(gti_id=gti, name=f"x/{gti}", display_name=f"c{n}", collection_type="CAMPAIGN",
                            aliases=[alias or f"CAMP.26.{n:03d}"])


def _ent(ip: str, ioc: str, seen: str = "2026-12-29T17:12:03Z", risk: int = 95) -> AffectedEntity:
    return AffectedEntity(entity_type="ASSET", indicators={"ip": [ip]}, risk_score=risk,
                          last_detection_time=seen, matched_iocs=[f"GTI~IOC_TYPE_IP~{ioc}"])


class _Ti:
    """Stands in for ThreatIntelWorkflows: fixed collections, impact and coverage per GTI ID."""

    def __init__(self, matched: List[ThreatCollection], profile: List[ThreatCollection],
                 impact: Dict[str, CollectionTenantImpact], rules: Dict[str, int],
                 coverage_error: str = "") -> None:
        self.matched, self.profile, self.impact, self.rules = matched, profile, impact, rules
        self.coverage_error = coverage_error
        self.list_calls: List[dict] = []

    def list_collections(self, **kw):
        self.list_calls.append(kw)
        return ThreatCollectionBatch(collections=self.matched if kw.get("has_tenant_matches") else self.profile)

    def tenant_impact(self, ids):
        return [self.impact.get(g, CollectionTenantImpact(gti_id=g)) for g in ids]

    def coverage(self, gti, resolve_rules=True):
        if self.coverage_error:
            raise RuntimeError(self.coverage_error)
        return CollectionCoverage(gti_id=gti, rules=[CoverageRule(rule_id=f"ur_{i}") for i in range(self.rules.get(gti, 0))])


def _cases_wf(hits: Dict[str, List[str]], fail: str = ""):
    wf = MagicMock()
    searched: List[str] = []

    def execute(query):
        value = query.query_text.split(":", 1)[-1].strip().strip('"')
        searched.append(value)
        if fail and value == fail:
            raise RuntimeError("429 quota")
        return SimpleNamespace(results=[SimpleNamespace(case_id=c, title="ATI Active Breach Rule Match", is_closed=False)
                                        for c in hits.get(value, [])])

    wf.execute.side_effect = execute
    return wf, searched


class Candidates(unittest.TestCase):
    def test_matched_capped_by_last_sighting_and_new_always_assessed(self) -> None:
        a, b, c, d = _col(1), _col(2), _col(3), _col(4)
        impact = {a.gti_id: CollectionTenantImpact(gti_id=a.gti_id, ioc_matches=1, affected_entities=[_ent("10.0.0.1", "9.9.9.1", seen="2025-01-01T00:00:00Z")]),
                  b.gti_id: CollectionTenantImpact(gti_id=b.gti_id, ioc_matches=1, affected_entities=[_ent("10.0.0.2", "9.9.9.2", seen="2026-12-31T00:00:00Z")]),
                  c.gti_id: CollectionTenantImpact(gti_id=c.gti_id, ioc_matches=1)}  # no entity detail: unknown recency
        ti = _Ti(matched=[a, b, c], profile=[a, d], impact=impact, rules={})
        out = AssessEmergingThreatsWorkflow(ti, _cases_wf({})[0]).execute(industries=["Financial Services"],
                                                                         max_collections=1)
        self.assertEqual(out.candidates_considered, 4)  # 3 matched + 1 new (a is both)
        self.assertTrue(out.truncated)
        self.assertEqual({i.collection.gti_id for i in out.items}, {b.gti_id, d.gti_id})
        self.assertTrue(any("1 most recently seen of 3 matched" in n for n in out.notes))

    def test_new_collections_by_create_time_campaigns_and_reports_by_default(self) -> None:
        ti = _Ti(matched=[], profile=[_col(1)], impact={}, rules={})
        AssessEmergingThreatsWorkflow(ti, _cases_wf({})[0]).execute(days=3)
        self.assertEqual(ti.list_calls[-1], {"types": ["campaign", "report"], "created_within_days": 3, "max_results": 100})
        AssessEmergingThreatsWorkflow(ti, _cases_wf({})[0]).execute(regions=["US"], types=["operation"])
        self.assertEqual(ti.list_calls[-1]["types"], ["operation"])
        self.assertEqual(ti.list_calls[-1]["created_within_days"], 7)
        self.assertEqual(ti.list_calls[0], {"has_tenant_matches": True, "max_results": 100})  # matched: any type, any age


class Verdicts(unittest.TestCase):
    def _run(self, impact, rules=None, hits=None, fail="", **kw):
        cols = [_col(n) for n in range(1, 6)]
        matched = [c for c in cols if c.gti_id in impact]
        ti = _Ti(matched=matched, profile=[c for c in cols if c not in matched][:2], impact=impact, rules=rules or {})
        wf, searched = _cases_wf(hits or {}, fail)
        out = AssessEmergingThreatsWorkflow(ti, wf).execute(industries=["Financial Services"], **kw)
        return {i.collection.aliases[0]: i for i in out.items}, out, searched

    def test_each_verdict_with_reason(self) -> None:
        g = _col(1).gti_id, _col(2).gti_id
        impact = {g[0]: CollectionTenantImpact(gti_id=g[0], ioc_matches=1, affected_entities=[_ent("172.16.6.103", "1.2.3.4")]),
                  g[1]: CollectionTenantImpact(gti_id=g[1], ioc_matches=2, affected_entities=[_ent("10.8.11.24", "23.129.64.133")])}
        items, out, _ = self._run(impact, rules={_col(3).gti_id: 4}, hits={"23.129.64.133": ["28522"]})
        self.assertEqual(items["CAMP.26.001"].verdict, "ACT_NOW")
        self.assertIn("no case found", items["CAMP.26.001"].reason)
        self.assertIn("last seen 2026-12-29T17:12:03Z", items["CAMP.26.001"].reason)
        self.assertEqual(items["CAMP.26.002"].verdict, "INVESTIGATE")
        self.assertEqual(items["CAMP.26.002"].cases[0]["matched_on"], "23.129.64.133")
        self.assertEqual(items["CAMP.26.002"].cases[0]["matched_by"], "ioc")
        self.assertIn("28522 (1 open) list the matched IOC as an entity", items["CAMP.26.002"].reason)
        self.assertEqual(items["CAMP.26.003"].verdict, "COVERED")
        self.assertEqual(items["CAMP.26.004"].verdict, "GAP")
        self.assertEqual([i.verdict for i in out.items], ["ACT_NOW", "INVESTIGATE", "GAP", "COVERED"])
        self.assertEqual(out.counts["MONITOR"], 0)

    def test_matched_ioc_value_is_searched_before_the_entity(self) -> None:
        g = _col(1).gti_id
        impact = {g: CollectionTenantImpact(gti_id=g, ioc_matches=1, affected_entities=[_ent("172.16.6.103", "5.6.7.8")])}
        self.assertEqual(AssessEmergingThreatsWorkflow.case_values(_Item(impact[g])), ["5.6.7.8", "172.16.6.103"])
        _, _, searched = self._run(impact, max_case_searches=1)
        self.assertEqual(searched, ["5.6.7.8"])

    def test_budget_is_shared_round_robin_and_unsearched_items_are_not_act_now(self) -> None:
        g = [_col(n).gti_id for n in (1, 2, 3)]
        impact = {gid: CollectionTenantImpact(gti_id=gid, ioc_matches=1, affected_entities=[
            _ent(f"10.0.{n}.1", f"9.9.{n}.1"), _ent(f"10.0.{n}.2", f"9.9.{n}.2")]) for n, gid in enumerate(g)}
        items, out, searched = self._run(impact, max_case_searches=2)
        self.assertEqual(searched, ["9.9.0.1", "9.9.1.1"])  # one value per collection first
        third = items["CAMP.26.003"]
        self.assertEqual(third.verdict, "INVESTIGATE")
        self.assertIn("budget ran out", third.reason)
        self.assertEqual(items["CAMP.26.001"].verdict, "ACT_NOW")
        self.assertIn("searched 1 of 4 values", items["CAMP.26.001"].reason)
        self.assertTrue(any("limited to 2 of 12" in n for n in out.notes))

    def test_entity_only_cases_are_named_as_such(self) -> None:
        g = _col(1).gti_id
        impact = {g: CollectionTenantImpact(gti_id=g, ioc_matches=1, affected_entities=[_ent("10.8.11.24", "9.9.9.9")])}
        items, _, _ = self._run(impact, hits={"10.8.11.24": [str(n) for n in range(100, 107)]})
        item = items["CAMP.26.001"]
        self.assertEqual(item.verdict, "INVESTIGATE")
        self.assertEqual({c["matched_by"] for c in item.cases}, {"entity"})
        self.assertIn("no case lists the matched IOC as an entity", item.reason)
        self.assertIn("and 2 more (7 open)", item.reason)

    def test_matches_without_entity_detail_are_unknown_not_act_now(self) -> None:
        g = _col(1).gti_id
        items, _, searched = self._run({g: CollectionTenantImpact(gti_id=g, ioc_matches=2)})
        self.assertEqual(searched, [])
        self.assertEqual(items["CAMP.26.001"].verdict, "INVESTIGATE")
        self.assertIn("no affected-entity detail", items["CAMP.26.001"].reason)

    def test_search_errors_are_recorded_and_not_act_now(self) -> None:
        g = _col(1).gti_id
        impact = {g: CollectionTenantImpact(gti_id=g, ioc_matches=1, affected_entities=[
            AffectedEntity(entity_type="ASSET", matched_iocs=["GTI~IOC_TYPE_IP~1.1.1.1"])])}
        items, _, _ = self._run(impact, fail="1.1.1.1")
        self.assertEqual(items["CAMP.26.001"].verdict, "INVESTIGATE")
        self.assertIn("every case search failed", items["CAMP.26.001"].reason)
        self.assertIn("429 quota", items["CAMP.26.001"].errors[0])

    def test_case_search_off_reports_unknown(self) -> None:
        g = _col(1).gti_id
        impact = {g: CollectionTenantImpact(gti_id=g, ioc_matches=1, affected_entities=[_ent("10.0.0.1", "9.9.9.9")])}
        items, _, searched = self._run(impact, search_cases=False)
        self.assertEqual(searched, [])
        self.assertIn("case search was not run", items["CAMP.26.001"].reason)

    def test_coverage_error_blocks_gap_and_is_recorded(self) -> None:
        cols = [_col(1)]
        ti = _Ti(matched=[], profile=cols, impact={}, rules={}, coverage_error="403 denied")
        out = AssessEmergingThreatsWorkflow(ti, _cases_wf({})[0]).execute(regions=["US"])
        self.assertEqual(out.items[0].verdict, "MONITOR")
        self.assertIn("403 denied", out.items[0].errors[0])

    def test_reports_skip_coverage_and_are_never_gap(self) -> None:
        rep = ThreatCollection(gti_id="report--26-10128919", name="x", display_name="r", collection_type="REPORT")
        ti = _Ti(matched=[], profile=[rep], impact={}, rules={})
        ti.coverage = MagicMock(side_effect=AssertionError("coverage must not be called for reports"))
        out = AssessEmergingThreatsWorkflow(ti, _cases_wf({})[0]).execute(industries=["Financial Services"])
        item = out.items[0]
        self.assertEqual(item.verdict, "MONITOR")
        self.assertIn("not published for reports", item.reason)
        self.assertIn("detection.tdo.generate", item.suggested_next_steps[1])

    def test_act_now_sorted_by_most_recent_sighting(self) -> None:
        g = _col(1).gti_id, _col(2).gti_id
        impact = {g[0]: CollectionTenantImpact(gti_id=g[0], ioc_matches=9, affected_entities=[_ent("10.0.0.1", "9.9.9.1", seen="2025-01-01T00:00:00Z")]),
                  g[1]: CollectionTenantImpact(gti_id=g[1], ioc_matches=1, affected_entities=[_ent("10.0.0.2", "9.9.9.2", seen="2026-12-31T00:00:00Z")])}
        _, out, _ = self._run(impact)
        self.assertEqual([i.collection.aliases[0] for i in out.items[:2]], ["CAMP.26.002", "CAMP.26.001"])


class _Item:
    def __init__(self, imp: CollectionTenantImpact) -> None:
        self.affected_entities = imp.affected_entities


class GtiIds(unittest.TestCase):
    def test_report_and_bare_uuid_ids_resolve_without_a_lookup(self) -> None:
        ad = MagicMock()
        wf = ThreatIntelWorkflows(ad)
        for ref in ("report--26-10023259", "9c020e57-20af-55cc-ae96-01946a622e80",
                    "projects/p/locations/us/instances/i/threatCollections/campaign--28951991-2d19-567e-92fa-253ab903200c"):
            self.assertEqual(wf.resolve_id(ref), ref.rsplit("/", 1)[-1])
        ad.list_threat_collections.assert_not_called()


if __name__ == "__main__":
    unittest.main()
