"""Offline tests for the YARA-L outcome pruner and curated rule copies."""

import unittest
from datetime import datetime, timezone
from types import SimpleNamespace

from secops_engine_sdk.engine.workflows.curated_rule_copy import (
    CuratedRuleCopyWorkflow,
    build_copy_text,
    map_content_hub_rule,
    meta_value,
)
from secops_engine_sdk.engine.workflows.yaral_outcome_prune import parse_outcome, prune_outcomes

NOW = datetime(2027, 1, 2, 10, 0, tzinfo=timezone.utc)


def _rule(n_extra=20, condition="$e", options="", multiline=True, name="my_rule"):
    extras = "\n".join(f"    $extra_{i} = $e.metadata.product_name" for i in range(n_extra))
    tmp = ("    $tmp1 = max(\n      if($e.security_result.action != \"BLOCK\", 2)\n    )\n"
           "    $tmp2 = max(if($e.security_result.action = \"BLOCK\", 1))\n"
           "    $result = arrays.index_to_str(strings.split(\"a,b,c\"), $tmp1 + $tmp2)\n") if multiline else ""
    opts = f"\n  options:\n    {options}\n" if options else ""
    return (f"rule {name} {{\n  meta:\n    author = \"x\" // a = comment\n  events:\n    $e.metadata.event_type = \"PROCESS_LAUNCH\"\n"
            f"  outcome:\n    $risk_score = 10\n    $victim_name = $e.principal.hostname\n{tmp}"
            f"    $suppression_key = $e.principal.hostname\n{extras}\n\n  condition:\n    {condition}\n{opts}}}\n")


class PruneTest(unittest.TestCase):
    def test_parses_multiline_assignments_and_dependencies(self):
        _, _, assigns = parse_outcome(_rule(2))
        by = {a.name: a for a in assigns}
        self.assertEqual(by["result"].deps, {"tmp1", "tmp2"})
        self.assertEqual(by["tmp1"].end - by["tmp1"].start, 3)
        self.assertEqual(len(assigns), 8)

    def test_under_limit_is_unchanged(self):
        r = prune_outcomes(_rule(5))
        self.assertFalse(r.changed)
        self.assertTrue(r.prunable)

    def test_prunes_to_limit_keeping_priorities_and_dependencies(self):
        r = prune_outcomes(_rule(25))
        self.assertTrue(r.changed)
        self.assertEqual(len(r.kept), 20)
        for must in ("risk_score", "victim_name", "result", "tmp1", "tmp2"):
            self.assertIn(must, r.kept)
        self.assertNotIn("suppression_key", r.required)  # no suppression_window option: optional
        self.assertEqual(r.dropped, [f"extra_{i}" for i in range(14, 25)])  # last in original order go first
        self.assertIn("// curated_copy: dropped", r.text)
        self.assertEqual(len(parse_outcome(r.text)[2]), 20)
        self.assertIn("condition:", r.text)

    def test_condition_and_suppression_are_required(self):
        r = prune_outcomes(_rule(25, condition="$e and $extra_24 > 0", options="suppression_window = 10m"))
        self.assertIn("extra_24", r.required)
        self.assertIn("suppression_key", r.kept)
        r2 = prune_outcomes(_rule(25), keep=["$extra_23"])
        self.assertIn("extra_23", r2.kept)

    def test_refuses_when_required_exceeds_limit(self):
        cond = "$e and " + " and ".join(f"$extra_{i} > 0" for i in range(21))
        r = prune_outcomes(_rule(22, condition=cond))
        self.assertFalse(r.prunable)
        self.assertFalse(r.changed)
        self.assertIn("required", r.reason)


def _fr(text, hidden=False, updated="2026-12-11T00:00:00Z"):
    return {"contentMetadata": {"id": "ur_abc", "displayName": "Rule", "updateTime": updated},
            "ruleSet": {"id": "rs", "displayName": "Set"}, "curatedRuleContent": {"precision": "BROAD"},
            "ruleTextHidden": hidden, "ruleText": "" if hidden else text}


class FakeEngine:
    def __init__(self, fr, existing_text=None):
        self.fr = fr
        self.existing_text = existing_text
        self.adapter = SimpleNamespace(get_featured_content_rule=lambda rid: self.fr)
        self.created, self.patched, self.deploy, self.retro, self.attached = [], [], [], [], []

    def verify_rule(self, text):
        return SimpleNamespace(success=True, diagnostics=[])

    def list_rules(self, all_pages=True):
        rules = [SimpleNamespace(display_name="curated_copy_my_rule", name="projects/x/rules/ru_1")] \
            if self.existing_text else []
        return SimpleNamespace(rules=rules)

    def get_rule(self, rid, view="FULL"):
        return SimpleNamespace(name="projects/x/rules/ru_1", text=self.existing_text)

    def create_rule(self, text):
        self.created.append(text)
        return SimpleNamespace(name="projects/x/rules/ru_new")

    def patch_rule(self, rid, text):
        self.patched.append(rid)

    def update_rule_deployment(self, rid, enabled=None, alerting=None):
        self.deploy.append((rid, enabled, alerting))
        return SimpleNamespace(enabled=enabled, alerting=alerting)

    def run_retrohunt(self, rid, **kw):
        self.retro.append((rid, kw))
        rh = SimpleNamespace(state="DONE", retrohunt_id="oh_1", process_start=NOW, process_end=NOW)
        return SimpleNamespace(retrohunt=rh, warnings=[])

    def list_rule_detections(self, rid, start_time=None, end_time=None, max_results=100):
        return SimpleNamespace(detections=[SimpleNamespace(detection_id="de_1"), SimpleNamespace(detection_id="de_2")],
                               truncated=False)

    def attach_case_evidence(self, case_id, ids, default_evidence_type):
        self.attached.append((case_id, ids, default_evidence_type))


class CuratedCopyTest(unittest.TestCase):
    def test_copy_text_renames_and_records_source(self):
        src = map_content_hub_rule(_fr(_rule(1)))
        text = build_copy_text(src, NOW)
        self.assertIn("rule curated_copy_my_rule {", text)
        self.assertEqual(meta_value(text, "curated_copy_source"), "ur_abc")
        self.assertEqual(meta_value(text, "curated_copy_source_updated"), "2026-12-11T00:00:00Z")
        self.assertIn('author = "x"', text)

    def test_prepare_blocks_hidden_logic(self):
        plan = CuratedRuleCopyWorkflow(FakeEngine(_fr("", hidden=True)), now=lambda: NOW).prepare("ur_abc")
        self.assertIn("hides", plan.blocked)
        with self.assertRaisesRegex(ValueError, "ur_"):
            CuratedRuleCopyWorkflow(FakeEngine(_fr(""))).prepare("ru_abc")

    def test_create_disabled_then_reuse_and_update(self):
        eng = FakeEngine(_fr(_rule(25)))
        wf = CuratedRuleCopyWorkflow(eng, now=lambda: NOW)
        with self.assertRaisesRegex(ValueError, "confirm"):
            wf.create("ur_abc")
        c = wf.create("ur_abc", confirm=True)
        self.assertTrue(c.created)
        self.assertEqual(eng.deploy[-1], ("ru_new", False, False))
        self.assertEqual(len(c.outcome_dropped), 11)  # 31 outcome variables, limit 20
        old = build_copy_text(map_content_hub_rule(_fr(_rule(1), updated="2026-01-01T00:00:00Z")), NOW)
        eng2 = FakeEngine(_fr(_rule(1)), existing_text=old)
        c2 = CuratedRuleCopyWorkflow(eng2, now=lambda: NOW).create("ur_abc", confirm=True)
        self.assertFalse(c2.created)
        self.assertIn("newer version", " ".join(c2.notes))
        c3 = CuratedRuleCopyWorkflow(eng2, now=lambda: NOW).create("ur_abc", update=True, confirm=True)
        self.assertTrue(c3.updated)
        self.assertEqual(eng2.patched, ["ru_1"])

    def test_retrohunt_attaches_detections(self):
        eng = FakeEngine(_fr(_rule(1)))
        r = CuratedRuleCopyWorkflow(eng, now=lambda: NOW).retrohunt("ur_abc", hours=6, attach_to_case="28935",
                                                                    confirm=True)
        self.assertEqual(r.detection_ids, ["de_1", "de_2"])
        self.assertEqual(eng.attached, [("28935", ["de_1", "de_2"], "EVIDENCE_TYPE_DETECTION")])
        self.assertTrue(eng.retro[0][1]["confirm"])


if __name__ == "__main__":
    unittest.main()
