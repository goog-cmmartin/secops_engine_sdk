"""Offline tests for the daily emerging-threats review runbook and the 30-day hunt cap."""

import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from secops_engine_sdk.engine.domain.threat_intel import AffectedEntity, ThreatAssessmentItem, ThreatCollection
from secops_engine_sdk.runbooks.threat_intel import daily_emerging_threats_review as d

NOW = datetime(2027, 1, 2, 9, 0, tzinfo=timezone.utc)


def _coll(alias, ctype="CAMPAIGN", created=datetime(2023, 8, 8, tzinfo=timezone.utc), desc="", gid=None):
    return ThreatCollection(gti_id=gid or f"campaign--{alias}", name=alias, display_name=f"{alias} title",
                            collection_type=ctype, description=desc, aliases=[alias], create_time=created,
                            associations=["TOOLX"])


def _item(alias, verdict="ACT_NOW", first="2026-12-26T15:52:52Z", last="2027-01-02T08:58:31Z", matches=3,
          rules=(), ctype="CAMPAIGN", created=datetime(2023, 8, 8, tzinfo=timezone.utc), entity_ip="10.0.0.1",
          desc=""):
    ents = [AffectedEntity(entity_type="ASSET", indicators={"ip": [entity_ip]}, risk_score=100,
                           first_detection_time=first, last_detection_time=last)] if matches else []
    return ThreatAssessmentItem(collection=_coll(alias, ctype, created, desc), verdict=verdict, reason="r",
                                ioc_matches=matches, affected_entities=ents, max_entity_risk=100 if matches else None,
                                covering_rule_ids=list(rules), last_seen=last if matches else None,
                                suggested_next_steps=["step"])


class FakeEngine:
    def __init__(self, items):
        self.items = items
        self.hunts = []
        self.tdo_inputs = []
        self.adapter = SimpleNamespace(list_featured_content_rules=self._featured)

    def assess_emerging_threats(self, **kw):
        return SimpleNamespace(items=self.items, notes=["n1"])

    def list_curated_rule_set_deployments(self):
        return SimpleNamespace(deployments=[
            SimpleNamespace(rule_set_id="rs1", precision="BROAD", enabled=True, alerting=False, display_name="Set 1"),
            SimpleNamespace(rule_set_id="rs2", precision="PRECISE", enabled=False, alerting=False, display_name="Set 2")])

    def _featured(self, page_size=1000, page_token=None):
        def fr(rid, rs, prec, hidden):
            return {"contentMetadata": {"id": rid, "displayName": rid.upper()}, "ruleSet": {"id": rs, "displayName": rs},
                    "curatedRuleContent": {"precision": prec}, "ruleTextHidden": hidden}
        return {"featuredContentRules": [fr("ur_a", "rs1", "BROAD", False), fr("UR_B", "rs2", "PRECISE", True)]}

    def run_threat_hunt(self, ttype, target, environment, start_time, end_time, confirm):
        self.hunts.append((ttype, target, start_time, end_time, confirm))
        return SimpleNamespace(operation="op/th-1", case_id="1", state="RUNNING")

    def generate_threat_detection_opportunities(self, text):
        self.tdo_inputs.append(text)
        return SimpleNamespace(tdos=[SimpleNamespace(id="t01", summary="s", techniques=["T1"], log_types=["L"],
                                                     log_type_ingestion={"L": True})], seconds=1.0, warnings=[])


class HuntWindowTest(unittest.TestCase):
    def test_matched_starts_from_tenant_sighting_not_publish_date(self):
        h = d.hunt_window(_item("CAMP.1"), NOW)
        self.assertEqual(h.start[:10], "2026-12-25")
        self.assertEqual(h.uncovered_before, "")
        self.assertEqual((h.target_type, h.target), ("campaign", "CAMP.1"))

    def test_old_tenant_evidence_is_capped_and_reported(self):
        h = d.hunt_window(_item("CAMP.1", first="2026-10-01T00:00:00Z"), NOW)
        self.assertEqual(h.days, 30.0)
        self.assertEqual(h.uncovered_before, "2026-09-30 to 2026-12-03")

    def test_unmatched_old_publication_is_not_uncovered_evidence(self):
        h = d.hunt_window(_item("CAMP.2", verdict="GAP", matches=0), NOW)
        self.assertEqual(h.uncovered_before, "")
        self.assertIn("before the 30-day hunt limit", h.basis)

    def test_operations_are_not_campaign_hunts(self):
        h = d.hunt_window(_item("OP.1", ctype="OPERATION"), NOW)
        self.assertEqual(h.target_type, "")
        self.assertIn("TOOLX", h.note)


class ReviewTest(unittest.TestCase):
    def test_buckets_entities_rules_and_markdown(self):
        items = [_item("CAMP.1", rules=["ur_a", "ur_b", "ur_missing"], desc="observed in late June 2023 and 2024-05-01"),
                 _item("CAMP.2", verdict="INVESTIGATE", last="2026-12-29T00:00:00Z"),
                 _item("CAMP.3", verdict="COVERED", matches=0, created=NOW - timedelta(hours=5), rules=["ur_a"])]
        r = d.build_review(FakeEngine(items), now=NOW)
        self.assertEqual({i.alias: i.bucket for i in r.items},
                         {"CAMP.1": "new_sighting", "CAMP.2": "ongoing", "CAMP.3": "new_today"})
        self.assertEqual(len(r.entities), 1)
        self.assertEqual(r.entities[0].collections, ["CAMP.1", "CAMP.2"])
        rules = {x.rule_id: x for x in r.items[0].rules}
        self.assertIn("Enabled without alerting", rules["ur_a"].recommendation)
        self.assertIn("custom copy", rules["ur_a"].recommendation)
        self.assertIn("Disabled", rules["ur_b"].recommendation)  # case-insensitive ID match
        self.assertIn("no retrohunt path", rules["ur_b"].recommendation)
        self.assertIn("Not in the Content Hub", rules["ur_missing"].recommendation)
        self.assertEqual(r.items[0].intel_dates, ["late June 2023", "2024-05-01"])
        md = d.render_markdown(r)
        self.assertIn("No profile given", md)
        self.assertIn("1 covering rules: 1 enabled, 0 alerting", md)

    def test_actions_bounded_and_windowed(self):
        items = [_item(f"CAMP.{n}") for n in range(5)] + [_item("OP.1", ctype="OPERATION")]
        eng = FakeEngine(items)
        r = d.build_review(eng, now=NOW, check_rules=False)
        started = d.start_hunts(eng, r)
        self.assertEqual(len(started), 3)
        self.assertTrue(all(h[0] == "campaign" and h[4] for h in eng.hunts))
        self.assertEqual(eng.hunts[0][2], datetime(2026, 12, 25, 15, 52, 52, tzinfo=timezone.utc))
        with self.assertRaisesRegex(ValueError, "At most 3"):
            d.start_hunts(eng, r, max_hunts=4)
        tdos = d.draft_tdos(eng, r, aliases=["CAMP.1"])
        self.assertEqual(tdos[0]["tdos"][0]["id"], "t01")
        self.assertLessEqual(len(eng.tdo_inputs[0]), d.TDO_INPUT_CHARS)
        self.assertIn("TOOLX", eng.tdo_inputs[0])


class BriefFixesTest(unittest.TestCase):
    def test_placeholders_associations_and_thin_rows(self):
        null = _item("CAMP.9")
        null.affected_entities[0].indicators = {"windowsSid": ["S-1-0-0"]}
        op = _item("OP.1", verdict="INVESTIGATE", ctype="OPERATION")
        op.collection.associations = ["threat-actor--1", "malware--2"]
        thin = _item("CAMP.8", verdict="INVESTIGATE", last="2026-12-20T00:00:00Z")
        thin.affected_entities = []
        thin.cases = []
        eng = FakeEngine([null, op, thin])
        names = {"threat-actor--1": "UNC1", "malware--2": "DARKGATE"}
        eng.get_ioc_association = lambda aid: SimpleNamespace(display_name=names[aid], association_type="X")
        r = d.build_review(eng, now=NOW, check_rules=False)
        self.assertEqual(r.entities[-1].placeholder, "null SID placeholder")
        opi = next(i for i in r.items if i.alias == "OP.1")
        self.assertIn("actor: UNC1; malware: DARKGATE", opi.hunt.note)
        self.assertFalse(any("Hunt the campaign" in s for s in opi.next_steps))
        md = d.render_markdown(r)
        self.assertIn("(null SID placeholder)", md)
        self.assertIn("Placeholder identities", md)
        self.assertIn("- Entities: windowsSid:S-1-0-0 (null SID placeholder)", md)
        self.assertIn("no affected-entity detail, so no case could be checked: CAMP.8", md)


class HuntCapTest(unittest.TestCase):
    def test_thirty_day_cap(self):
        from secops_engine_sdk.engine.workflows.threat_hunt import MAX_DAYS, ThreatHuntWorkflow

        self.assertEqual(MAX_DAYS, 30)
        with self.assertRaisesRegex(ValueError, "between 1 and 30"):
            ThreatHuntWorkflow._interval(31, None, None)
        with self.assertRaisesRegex(ValueError, "at most 30 days"):
            ThreatHuntWorkflow._interval(7, NOW - timedelta(days=31), NOW)
        s, e = ThreatHuntWorkflow._interval(7, NOW - timedelta(days=30), NOW)
        self.assertEqual(e - s, timedelta(days=30))


if __name__ == "__main__":
    unittest.main()
