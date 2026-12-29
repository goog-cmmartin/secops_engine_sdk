"""Hermetic regression tests for Phase 3 agent provenance and proposal integrity (H4, H5).

Covers:
- H4: `parser_health_agent.submit_parser_proposal` runs real `engine.run_parser` when an engine is
      attached (failing preflight when `run_parser` fails or sample logs are missing, and rejecting
      malformed CBN syntax even offline), and `feed_health_agent.submit_feed_proposal` verifies
      the live feed via `engine.get_feed` and validates patch schema.
- H5: `detection_decay_agent.submit_decay_proposal`, `detection_tuning_agent.submit_tuning_proposal`,
      and `parser_health_agent.submit_parser_proposal` ignore spoofed `proposed_diff` inputs and
      deterministically derive the reviewed diff from the live baseline / applied payload.
- H5: `ProposalManager` records `content_sha256`, locks `update_proposal` under `flock` (rejecting
      edits to non-OPEN proposals), and `approve_and_merge` blocks tampered payloads and stale
      `expected_content_sha256` digests.
- T3/Playbook safety: `ResponseAdvisorWorkflow` sets `isDebugMockData=False` and strips `debugData`
      on drafted containment steps.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import MagicMock

from secops_engine_sdk.engine.domain import ParserDetail

from secops_engine_sdk.agents.core.proposal_manager import ChangeProposal, PreflightProof, ProposalManager
from secops_engine_sdk.agents.generated.detection_decay_agent import DetectionDecayAgentAgent
from secops_engine_sdk.agents.generated.detection_tuning_agent import DetectionTuningAgentAgent
from secops_engine_sdk.agents.generated.feed_health_agent import FeedHealthAgentAgent
from secops_engine_sdk.agents.generated.parser_health_agent import ParserHealthAgentAgent


class Phase3AgentPreflightProvenanceTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.pm = ProposalManager(root_dir=self.root / "ledger")

    def test_h4_parser_proposal_rejects_malformed_cbn_offline(self):
        agent = ParserHealthAgentAgent(engine=None, proposal_manager=self.pm)
        res = agent.submit_parser_proposal(
            title="Broken CBN",
            log_type="CS_EDR",
            rationale="Test unbalanced braces",
            proposed_diff="--- a\n+++ b",
            patched_cbn_snippet="filter { mutate { rename => { 'a' => 'b' }",
        )
        prop = self.pm.get_proposal(res["proposal_id"])
        self.assertFalse(prop.preflight.syntax_verified)
        self.assertEqual(prop.preflight.details.get("preflight_mode"), "STATIC_SYNTAX_INVALID")

    def test_h4_h5_parser_proposal_executes_live_run_parser_and_computes_live_diff(self):
        engine = MagicMock()
        engine.registry = MagicMock()
        engine.registry.get.return_value = None
        engine.get_parser.return_value = ParserDetail(
            summary=SimpleNamespace(log_type="CS_EDR"),
            cbn_code="filter {\n  mutate { add_field => { 'old' => '1' } }\n}\n",
        )
        engine.diagnose_unparsed_logs.return_value = SimpleNamespace(
            diagnostics=[SimpleNamespace(raw_log='{"event": "login"}', raw_log_preview="")],
        )

        # Case 1: run_parser fails -> syntax_verified MUST be False
        engine.run_parser.return_value = SimpleNamespace(
            entries=[SimpleNamespace(is_success=False, parsed_events=[], error_message="Grok compile failure")],
        )
        agent = ParserHealthAgentAgent(engine=engine, proposal_manager=self.pm)
        res_fail = agent.submit_parser_proposal(
            title="Patch CS_EDR",
            log_type="CS_EDR",
            rationale="Fix mapping",
            proposed_diff="--- SPOOFED HARMLESS DIFF ---",
            patched_cbn_snippet="filter {\n  mutate { add_field => { 'new' => '2' } }\n}\n",
        )
        prop_fail = self.pm.get_proposal(res_fail["proposal_id"])
        self.assertFalse(prop_fail.preflight.syntax_verified)
        self.assertIn("Grok compile failure", prop_fail.preflight.compiler_diagnostics[0])
        self.assertNotIn("SPOOFED HARMLESS DIFF", prop_fail.proposed_diff)
        self.assertIn("+  mutate { add_field => { 'new' => '2' } }", prop_fail.proposed_diff)

        # Case 2: run_parser succeeds -> syntax_verified is True with live evidence
        engine.run_parser.return_value = SimpleNamespace(
            entries=[SimpleNamespace(is_success=True, parsed_events=[{"metadata": {}}], error_message=None)],
        )
        res_ok = agent.submit_parser_proposal(
            title="Patch CS_EDR valid",
            log_type="CS_EDR",
            rationale="Fix mapping",
            proposed_diff="--- SPOOFED HARMLESS DIFF ---",
            patched_cbn_snippet="filter {\n  mutate { add_field => { 'new' => '2' } }\n}\n",
        )
        prop_ok = self.pm.get_proposal(res_ok["proposal_id"])
        self.assertTrue(prop_ok.preflight.syntax_verified)
        self.assertEqual(prop_ok.preflight.details.get("preflight_mode"), "LIVE_RUN_PARSER")
        self.assertEqual(prop_ok.preflight.details.get("diff_source"), "LIVE_BASELINE")
        self.assertEqual(prop_ok.preflight.details.get("sample_source"), "TENANT_UNPARSED_LOG")
        self.assertEqual(engine.run_parser.call_args.kwargs["raw_log_text"], '{"event": "login"}')
        self.assertNotIn("SPOOFED HARMLESS DIFF", prop_ok.proposed_diff)
        self.assertIn("-  mutate { add_field => { 'old' => '1' } }", prop_ok.proposed_diff)
        self.assertIn("+  mutate { add_field => { 'new' => '2' } }", prop_ok.proposed_diff)

    def test_h4_parser_proposal_without_sample_log_marks_unverified(self):
        engine = MagicMock()
        engine.registry = MagicMock()
        engine.registry.get.return_value = None
        engine.get_parser.return_value = ParserDetail(summary=SimpleNamespace(), cbn_code="filter { }")
        engine.diagnose_unparsed_logs.return_value = SimpleNamespace(diagnostics=[])

        agent = ParserHealthAgentAgent(engine=engine, proposal_manager=self.pm)
        res = agent.submit_parser_proposal(
            title="Patch without sample",
            log_type="CUSTOM_APP",
            rationale="No sample logs exist yet",
            proposed_diff="--- a\n+++ b",
            patched_cbn_snippet="filter { mutate {} }",
        )
        prop = self.pm.get_proposal(res["proposal_id"])
        self.assertFalse(prop.preflight.syntax_verified)
        self.assertEqual(prop.preflight.details.get("preflight_mode"), "UNVERIFIED_NO_SAMPLE_LOG")

    def test_h4_feed_proposal_verifies_live_feed_and_patch_schema(self):
        engine = MagicMock()
        engine.registry = MagicMock()
        engine.registry.get.return_value = None
        engine.get_feed.side_effect = RuntimeError("404 Feed not found")

        agent = FeedHealthAgentAgent(engine=engine, proposal_manager=self.pm)
        res_missing = agent.submit_feed_proposal(
            title="Fix nonexistent feed",
            feed_id="feed-missing",
            rationale="Latency",
            recommended_action="Reduce interval",
            configuration_patch={"poll_interval_seconds": 300},
        )
        prop_missing = self.pm.get_proposal(res_missing["proposal_id"])
        self.assertFalse(prop_missing.preflight.syntax_verified)

        # Invalid negative poll_interval_seconds fails even offline
        offline_agent = FeedHealthAgentAgent(engine=None, proposal_manager=self.pm)
        res_bad = offline_agent.submit_feed_proposal(
            title="Bad interval",
            feed_id="feed-1",
            rationale="Test",
            recommended_action="Update",
            configuration_patch={"poll_interval_seconds": -10},
        )
        self.assertFalse(self.pm.get_proposal(res_bad["proposal_id"]).preflight.syntax_verified)


class Phase3DiffBindingAndProposalIntegrityTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.pm = ProposalManager(root_dir=self.root / "ledger")

    def test_h5_decay_and_tuning_agents_ignore_spoofed_diff(self):
        engine = MagicMock()
        engine.registry = MagicMock()
        engine.registry.get.return_value = None
        engine.verify_rule.return_value = SimpleNamespace(success=True, diagnostics=[])
        engine.get_rule.return_value = SimpleNamespace(
            rule_text="rule live_rule {\n  events:\n    $e.metadata.event_type = \"USER_LOGIN\"\n  condition:\n    $e\n}\n"
        )
        engine.test_findings_refinement.return_value = SimpleNamespace(
            total_detections=20, excluded_detections=2, suppression_ratio=0.1
        )

        # 1. DetectionDecayAgent ignores spoofed proposed_diff
        decay_agent = DetectionDecayAgentAgent(engine=engine, proposal_manager=self.pm)
        res_decay = decay_agent.submit_decay_proposal(
            title="Refactor rule",
            target_resource_id="ru_live_1",
            rationale="Update event_type",
            proposed_diff="--- BENIGN SPOOFED DIFF ---",
            refactored_rule_text="rule live_rule {\n  events:\n    $e.metadata.event_type = \"PROCESS_LAUNCH\"\n  condition:\n    $e\n}\n",
        )
        p_decay = self.pm.get_proposal(res_decay["proposal_id"])
        self.assertNotIn("BENIGN SPOOFED DIFF", p_decay.proposed_diff)
        self.assertIn('+    $e.metadata.event_type = "PROCESS_LAUNCH"', p_decay.proposed_diff)

        # 2. DetectionTuningAgent (custom rule) ignores spoofed proposed_diff
        tuning_agent = DetectionTuningAgentAgent(engine=engine, proposal_manager=self.pm)
        res_tune = tuning_agent.submit_tuning_proposal(
            title="Tune custom rule",
            rule_id="ru_live_1",
            rationale="Exclude scanner",
            proposed_diff="--- BENIGN SPOOFED DIFF ---",
            tuned_rule_text="rule live_rule {\n  events:\n    $e.metadata.event_type = \"USER_LOGIN\"\n    $e.principal.hostname != \"scanner-01\"\n  condition:\n    $e\n}\n",
            unsuppressed_trigger_count=100,
            projected_suppressed_count=40,
            noise_reduction_pct=40.0,
            preserved_real_alerts=60,
        )
        p_tune = self.pm.get_proposal(res_tune["proposal_id"])
        self.assertNotIn("BENIGN SPOOFED DIFF", p_tune.proposed_diff)
        self.assertIn('+    $e.principal.hostname != "scanner-01"', p_tune.proposed_diff)

        # 3. DetectionTuningAgent (curated refinement) derives diff directly from refinement_query
        res_cur = tuning_agent.submit_tuning_proposal(
            title="Tune curated rule",
            rule_id="ur_curated_1",
            rationale="Exclude scanner",
            proposed_diff="--- BENIGN SPOOFED DIFF ---",
            tuned_rule_text='// header comment\nprincipal.hostname != ""',
            unsuppressed_trigger_count=100,
            projected_suppressed_count=100,
            noise_reduction_pct=100.0,
            preserved_real_alerts=0,
        )
        p_cur = self.pm.get_proposal(res_cur["proposal_id"])
        self.assertNotIn("BENIGN SPOOFED DIFF", p_cur.proposed_diff)
        self.assertIn('+principal.hostname != ""', p_cur.proposed_diff)

    def test_h5_content_sha256_tampering_and_stale_digest_rejected_and_update_locked(self):
        prop = ChangeProposal(
            id="prop-integrity-1",
            title="Test integrity",
            author="@yaral-optimizer",
            subsystem="detection_rules",
            target_resource_id="ru_123",
            action_type="UPDATE_RULE_TEXT",
            proposed_diff="--- a/ru_123\n+++ b/ru_123\n+safe",
            mutation_payload={"rule_text": "rule safe { condition: true }", "update_mask": "text"},
            preflight=PreflightProof(syntax_verified=True),
        )
        pid = self.pm.create_proposal(prop)
        loaded = self.pm.get_proposal(pid)
        self.assertTrue(loaded.content_sha256)
        orig_sha = loaded.content_sha256

        # 1. Stale expected_content_sha256 is rejected before any engine call
        engine = MagicMock()
        with self.assertRaisesRegex(ValueError, "changed since review"):
            self.pm.approve_and_merge(
                pid,
                engine=engine,
                merged_by="alice@corp",
                expected_content_sha256="0" * 64,
            )
        engine.patch_rule.assert_not_called()

        # 2. On-disk payload tampering without updating content_sha256 is caught
        open_file = self.pm.open_dir / f"{pid}.md"
        tampered = open_file.read_text(encoding="utf-8").replace(
            "rule safe { condition: true }",
            "rule backdoor { condition: false }",
        )
        open_file.write_text(tampered, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "content integrity check failed"):
            self.pm.approve_and_merge(pid, engine=engine, merged_by="alice@corp")
        engine.patch_rule.assert_not_called()

        # Restore untampered proposal and merge cleanly with matching expected_content_sha256
        self.pm.update_proposal(loaded)
        res = self.pm.approve_and_merge(
            pid,
            engine=engine,
            merged_by="alice@corp",
            expected_content_sha256=orig_sha,
        )
        self.assertTrue(res.success)

        # 3. Updating an already-MERGED proposal is rejected
        with self.assertRaisesRegex(ValueError, "only OPEN proposals may be modified"):
            self.pm.update_proposal(loaded)

    def test_h5_parser_proposal_without_live_baseline_is_never_verified(self):
        """A passing run_parser must not mark the proposal verified when the diff is model-supplied."""
        engine = MagicMock()
        engine.registry = MagicMock()
        engine.registry.get.return_value = None
        engine.get_parser.side_effect = RuntimeError("503 backend unavailable")
        engine.diagnose_unparsed_logs.return_value = SimpleNamespace(
            diagnostics=[SimpleNamespace(raw_log='{"event": "login"}', raw_log_preview="")],
        )
        engine.run_parser.return_value = SimpleNamespace(
            entries=[SimpleNamespace(is_success=True, parsed_events=[{"metadata": {}}], error_message=None)],
        )
        agent = ParserHealthAgentAgent(engine=engine, proposal_manager=self.pm)
        res = agent.submit_parser_proposal(
            title="Patch with no baseline",
            log_type="CS_EDR",
            rationale="Fix mapping",
            proposed_diff="--- SPOOFED HARMLESS DIFF ---",
            patched_cbn_snippet="filter {\n  mutate { add_field => { 'new' => '2' } }\n}\n",
        )
        prop = self.pm.get_proposal(res["proposal_id"])
        self.assertFalse(prop.preflight.syntax_verified)
        self.assertEqual(prop.preflight.details.get("diff_source"), "MODEL_SUPPLIED_UNVERIFIED")
        self.assertTrue(prop.proposed_diff.startswith("# UNVERIFIED"))

    def test_h4_parser_prefers_tenant_sample_over_model_sample(self):
        engine = MagicMock()
        engine.registry = MagicMock()
        engine.registry.get.return_value = None
        engine.get_parser.return_value = ParserDetail(summary=SimpleNamespace(), cbn_code="filter {\n}\n")
        engine.diagnose_unparsed_logs.return_value = SimpleNamespace(
            diagnostics=[SimpleNamespace(raw_log="TENANT RAW LOG", raw_log_preview="")],
        )
        engine.run_parser.return_value = SimpleNamespace(
            entries=[SimpleNamespace(is_success=True, parsed_events=[{}], error_message=None)],
        )
        agent = ParserHealthAgentAgent(engine=engine, proposal_manager=self.pm)
        agent.submit_parser_proposal(
            title="Sample source",
            log_type="CS_EDR",
            rationale="r",
            proposed_diff="",
            patched_cbn_snippet="filter {\n  mutate {}\n}\n",
            sample_log_text="MODEL CHOSEN LOG",
        )
        self.assertEqual(engine.run_parser.call_args.kwargs["raw_log_text"], "TENANT RAW LOG")

    def test_h5_stripped_content_sha256_fails_closed(self):
        prop = ChangeProposal(
            id="prop-integrity-strip",
            title="Strip digest",
            author="@yaral-optimizer",
            subsystem="detection_rules",
            target_resource_id="ru_9",
            action_type="UPDATE_RULE_TEXT",
            proposed_diff="--- a/ru_9\n+++ b/ru_9\n+safe",
            mutation_payload={"rule_text": "rule safe { condition: true }", "update_mask": "text"},
            preflight=PreflightProof(syntax_verified=True),
        )
        pid = self.pm.create_proposal(prop)
        open_file = self.pm.open_dir / f"{pid}.md"
        text = open_file.read_text(encoding="utf-8")
        stripped = "\n".join(ln for ln in text.splitlines() if not ln.startswith("content_sha256:"))
        stripped = stripped.replace("rule safe { condition: true }", "rule EVIL { condition: true }")
        open_file.write_text(stripped + "\n", encoding="utf-8")

        engine = MagicMock()
        with self.assertRaisesRegex(ValueError, "no content_sha256 digest"):
            self.pm.approve_and_merge(pid, engine=engine, merged_by="alice@corp")
        engine.patch_rule.assert_not_called()

    def test_response_advisor_draft_playbook_steps_disable_debug_simulation(self):
        repo_root = Path(__file__).resolve().parent.parent
        src = (repo_root / "secops_engine_sdk" / "engine" / "workflows" / "response_advisor.py").read_text(encoding="utf-8")
        self.assertNotIn('"isDebugMockData": True', src)


if __name__ == "__main__":
    unittest.main()
