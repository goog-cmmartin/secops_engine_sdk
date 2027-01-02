"""Tests for the persona side-effect guard in scripts/validate_knowledge.py."""

import unittest

from scripts.validate_knowledge import (
    SIDE_EFFECT_OWNERS,
    SIDE_EFFECT_PARAMS,
    build_registry,
    check_persona_side_effects,
)

TIER1_WRITES = [
    "case.triage",
    "case.ai_investigate",
    "case.detection.correlate",
    "case.related_by_entity",
    "case.comment",
    "case.evidence.attach",
    "case.set_stage",
]


class PersonaSideEffectGuardTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = build_registry()

    def test_tier1_shape_passes_with_pins(self):
        pins = {"case.ai_investigate": {"escalate_incident": False, "escalate_alert_priority": None}}
        self.assertEqual(check_persona_side_effects("t1", TIER1_WRITES, pins, self.registry), [])

    def test_missing_pins_are_reported(self):
        errors = check_persona_side_effects("t1", TIER1_WRITES, {}, self.registry)
        joined = "\n".join(errors)
        self.assertEqual(len(errors), 2, joined)
        self.assertIn("'sets_incident_flag' (parameter 'escalate_incident')", joined)
        self.assertIn("'changes_alert_priority' (parameter 'escalate_alert_priority')", joined)

    def test_catches_the_original_tier2_gap(self):
        # Tier 2 before it gained case_alert.set_priority.
        writes = TIER1_WRITES + ["case.set_incident"]
        errors = check_persona_side_effects("t2", writes, {}, self.registry)
        self.assertEqual(len(errors), 1)
        self.assertIn("case_alert.set_priority", errors[0])
        self.assertEqual(
            check_persona_side_effects("t2", writes + ["case_alert.set_priority"], {}, self.registry), []
        )

    def test_pin_must_be_off(self):
        writes = ["case.triage", "case.comment"]
        on = {"case.triage": {"apply_stage_update": True}}
        off = {"case.triage": {"apply_stage_update": False}}
        self.assertEqual(len(check_persona_side_effects("p", writes, on, self.registry)), 1)
        self.assertEqual(check_persona_side_effects("p", writes, off, self.registry), [])

    def test_owning_capability_itself_is_not_flagged(self):
        self.assertEqual(
            check_persona_side_effects("p", ["case.comment", "case.set_incident"], {}, self.registry), []
        )

    def test_maps_reference_registered_capabilities_and_parameters(self):
        import inspect

        for owners in SIDE_EFFECT_OWNERS.values():
            for owner in owners:
                self.assertIsNotNone(self.registry.get(owner), owner)
        for (cap_id, effect), param in SIDE_EFFECT_PARAMS.items():
            cap = self.registry.get(cap_id)
            self.assertIsNotNone(cap, cap_id)
            self.assertIn(effect, cap.side_effects, (cap_id, effect))
            self.assertIn(param, inspect.signature(cap.handler).parameters, (cap_id, param))


if __name__ == "__main__":
    unittest.main()
