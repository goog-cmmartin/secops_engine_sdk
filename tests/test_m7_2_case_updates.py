import pytest
import unittest
from secops_engine_sdk.engine.facade import SecOpsEngine
from tests.test_helpers import get_live_engine
from tests.live_guard import require_live_writes


@pytest.mark.live
class TestMilestone72CaseUpdates(unittest.TestCase):
    """Acceptance tests for Case update capabilities and lifecycle management."""

    @classmethod
    def setUpClass(cls):
        cls.engine = get_live_engine()

    def test_case_update_capabilities_registered(self):
        """Verify new case update capabilities are registered in the capability registry."""
        capabilities = {c.capability_id: c for c in self.engine.registry.list_capabilities()}

        expected_ids = [
            "case.update",
            "case.assign",
            "case.set_stage",
            "case.set_incident",
            "case_alert.update",
            "case_alert.set_priority",
            "case_alert.create_recommendation",
            "case_alert.fetch_recommendation",
            "case_alert.get_recommendation",
            "case.get_or_create_summary",
            "case.get_summary",
        ]
        for cap_id in expected_ids:
            self.assertIn(cap_id, capabilities, f"Missing registered capability: {cap_id}")
            cap = capabilities[cap_id]
            self.assertEqual(cap.domain, "case")

    def test_live_case_assignment_and_stage_updates(self):
        """Tests mutating case assignee and stage against live Google SecOps and restoring original values."""
        require_live_writes(self)
        # Query a live case to use as test target
        cases_batch = self.engine.search_cases(page_size=1)
        if not cases_batch.results:
            self.skipTest("No live cases available for testing.")

        target_case_id = cases_batch.results[0].case_id
        orig_case = self.engine.adapter.get_case(target_case_id)
        orig_assignee = orig_case.get("assignee")
        orig_stage = orig_case.get("stage")
        orig_incident = orig_case.get("incident", False)
        # Marking a case as an incident also raises its priority (observed live: LOW -> CRITICAL),
        # and un-marking it does not lower it again, so priority must be restored too.
        orig_priority = orig_case.get("priority")

        # Pick a stage configured on this tenant that differs from the current one.
        stage_defs = self.engine.adapter.list_case_stage_definitions().get("caseStageDefinitions", [])
        stage_names = [d.get("displayName") for d in stage_defs if d.get("displayName")]
        new_stage = next((s for s in stage_names if s != orig_stage), None)
        if not new_stage:
            self.skipTest("Tenant has no alternative case stage to transition to.")

        try:
            # 1. Test role assignment (@Tier1)
            res1 = self.engine.assign_case(case_id=target_case_id, assignee="@Tier1")
            self.assertEqual(res1.case_id, target_case_id)
            self.assertEqual(res1.assignee, "@Tier1")

            # 2. Test stage transition (and that unknown stages are rejected before any API call)
            with self.assertRaises(ValueError):
                self.engine.set_case_stage(case_id=target_case_id, stage="Not A Real Stage")
            res2 = self.engine.set_case_stage(case_id=target_case_id, stage=new_stage)
            self.assertEqual(res2.case_id, target_case_id)
            self.assertEqual(res2.stage, new_stage)

            # 3. Test incident marker
            res3 = self.engine.set_case_incident(case_id=target_case_id, incident=True)
            self.assertEqual(res3.case_id, target_case_id)
            self.assertTrue(res3.incident)

        finally:
            # Restore only fields that differ: the API rejects no-op updates
            # (e.g. HTTP 400 "The case stage is already set to Triage").
            current = self.engine.adapter.get_case(target_case_id)
            restore_updates = {}
            for field, orig in (
                ("assignee", orig_assignee),
                ("stage", orig_stage),
                ("incident", orig_incident),
                ("priority", orig_priority),
            ):
                if orig is not None and current.get(field) != orig:
                    restore_updates[field] = orig
            if restore_updates:
                self.engine.adapter.update_case(
                    case_id=target_case_id,
                    updates=restore_updates,
                    update_mask=",".join(restore_updates),
                )

    def test_live_case_alert_priority_update(self):
        """Tests updating case alert priority on a live case alert and restoring."""
        require_live_writes(self)
        cases_batch = self.engine.search_cases(page_size=5)
        target_case_id = None
        target_alert_id = None
        orig_priority = None

        for c in cases_batch.results:
            alerts = self.engine.adapter.list_case_alerts(c.case_id)
            if alerts:
                target_case_id = c.case_id
                target_alert = alerts[0]
                target_alert_id = target_alert.get("name", "").split("/")[-1] or target_alert.get("identifier")
                orig_priority = target_alert.get("priority")
                break

        if not target_case_id or not target_alert_id:
            self.skipTest("No case with alerts available for alert priority test.")

        try:
            # Update priority to CRITICAL
            res = self.engine.set_case_alert_priority(
                case_id=target_case_id,
                alert_id=target_alert_id,
                priority="CRITICAL",
            )
            self.assertEqual(res.case_id, target_case_id)
            self.assertEqual(res.alert_id, target_alert_id)
            self.assertIn("CRITICAL", str(res.priority).upper())

        finally:
            if orig_priority:
                self.engine.adapter.update_case_alert(
                    case_id=target_case_id,
                    alert_id=target_alert_id,
                    updates={"priority": orig_priority},
                    update_mask="priority",
                )

    def test_live_soar_users_with_filter(self):
        """Tests listing SOAR users with a server-side filter expression."""
        res = self.engine.adapter.list_soar_users(
            filter="(accountState = 'Active')",
            page_size=10,
        )
        self.assertIsInstance(res, dict)
        users = res.get("legacySoarUsers", [])
        self.assertIsInstance(users, list)
    def test_live_case_alert_recommendation_lifecycle(self):
        """Tests triggering and fetching a Gemini AI Case Alert Recommendation against live endpoints."""
        require_live_writes(self)
        cases_batch = self.engine.search_cases(page_size=5)
        target_case_id = None
        target_alert_id = None

        for c in cases_batch.results:
            alerts = self.engine.adapter.list_case_alerts(c.case_id)
            if alerts:
                target_case_id = c.case_id
                target_alert = alerts[0]
                target_alert_id = target_alert.get("name", "").split("/")[-1] or target_alert.get("identifier")
                break

        if not target_case_id or not target_alert_id:
            self.skipTest("No case with alerts available for recommendation test.")

        # 1. Test create_case_alert_recommendation
        job = self.engine.create_case_alert_recommendation(
            case_id=target_case_id,
            alert_id=target_alert_id,
        )
        self.assertEqual(job.case_id, target_case_id)
        self.assertEqual(job.alert_id, target_alert_id)
        self.assertTrue(bool(job.recommendation_id))

        # 2. Test fetch_case_alert_recommendation
        rec = self.engine.fetch_case_alert_recommendation(
            case_id=target_case_id,
            recommendation_id=job.recommendation_id,
        )
        self.assertEqual(rec.case_id, target_case_id)
        self.assertEqual(rec.recommendation_id, job.recommendation_id)
        self.assertIn(rec.state, ("SUCCEEDED", "RUNNING", "FAILED", "UNSPECIFIED"))

        # 3. Test get_case_alert_recommendation workflow with short timeout
        wf_rec = self.engine.get_case_alert_recommendation(
            case_id=target_case_id,
            alert_id=target_alert_id,
            timeout_sec=5.0,
            poll_interval_sec=1.0,
        )
        self.assertEqual(wf_rec.case_id, target_case_id)
        self.assertTrue(bool(wf_rec.recommendation_id))
        self.assertIn(wf_rec.state, ("SUCCEEDED", "RUNNING", "FAILED", "UNSPECIFIED"))

    def test_live_case_ai_summary_lifecycle(self):
        """Tests retrieving/generating a Gemini AI Case Summary against live endpoints."""
        require_live_writes(self)
        cases_batch = self.engine.search_cases(page_size=1)
        if not cases_batch.results:
            self.skipTest("No live cases available for AI summary test.")
        target_case_id = str(cases_batch.results[0].case_id)

        # 1. Test get_or_create_case_summary
        summary = self.engine.get_or_create_case_summary(case_id=target_case_id)
        self.assertEqual(summary.case_id, target_case_id)
        self.assertIn(summary.state, ("SUCCESSFUL", "IN_PROGRESS", "PENDING_START", "ERROR", "SUMMARY_STATE_UNSPECIFIED"))
        if summary.state == "SUCCESSFUL":
            self.assertTrue(bool(summary.summary))
            self.assertIsInstance(summary.reasons, list)
            self.assertIsInstance(summary.next_steps, list)

        # 2. Test get_case_summary polled workflow
        polled_summary = self.engine.get_case_summary(case_id=target_case_id, timeout_sec=15.0, poll_interval_sec=2.0)
        self.assertEqual(polled_summary.case_id, target_case_id)
        self.assertIn(polled_summary.state, ("SUCCESSFUL", "IN_PROGRESS", "PENDING_START", "ERROR", "SUMMARY_STATE_UNSPECIFIED"))


if __name__ == "__main__":
    unittest.main()
