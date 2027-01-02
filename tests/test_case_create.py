"""Offline tests for case.create_manual."""

import unittest
from unittest import mock

from secops_engine_sdk.engine.workflows.case_create import CreateManualCaseWorkflow, normalize_priority


class CreateManualCaseTest(unittest.TestCase):
    def _wf(self, payload="28943"):
        adapter = mock.MagicMock()
        adapter.create_manual_case.return_value = {"payload": payload}
        attach = mock.MagicMock()
        return CreateManualCaseWorkflow(adapter, caller_soar_user=lambda: "guid-me", attach=attach), adapter, attach

    def test_body_defaults_and_attach(self):
        wf, adapter, attach = self._wf()
        r = wf.execute("T", reason="why", priority="PRIORITY_HIGH", tags=["a"], alert_name="A",
                       evidence_ids=["de_1", "de_2"], confirm=True)
        adapter.create_manual_case.assert_called_once_with(
            {"title": "T", "assignedUser": "guid-me", "environment": "Default Environment", "priority": "HIGH",
             "reason": "why", "tags": ["a"], "alertName": "A"})
        attach.assert_called_once_with("28943", ["de_1", "de_2"])
        self.assertEqual((r.case_id, r.attached, r.priority), ("28943", 2, "HIGH"))

    def test_guards(self):
        wf, _, attach = self._wf()
        with self.assertRaisesRegex(ValueError, "confirm"):
            wf.execute("T")
        with self.assertRaisesRegex(ValueError, "title"):
            wf.execute(" ", confirm=True)
        with self.assertRaisesRegex(ValueError, "priority"):
            normalize_priority("URGENT")
        wf2, _, _ = self._wf(payload="")
        with self.assertRaisesRegex(RuntimeError, "no case ID"):
            wf2.execute("T", confirm=True)
        r = wf.execute("T", assigned_user="guid-other", evidence_ids=[f"de_{i}" for i in range(150)], confirm=True)
        self.assertEqual(r.assigned_user, "guid-other")
        self.assertEqual(r.attached, 100)
        self.assertIn("first 100 of 150", r.notes[0])


if __name__ == "__main__":
    unittest.main()
