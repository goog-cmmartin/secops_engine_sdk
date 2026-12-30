"""Hermetic regression tests for reliability fixes and the PR #4/#5 review follow-ups.

Covers:
- Review follow-ups: IAP key refresh cooldown, broader `.env` forbidden keys, ADK `instruction=`
  parameter name in the standalone agents.
- Proposals: lock file kept on release, manual-apply/abandon take the lock and validate ids, the
  write-ahead APPLYING marker (no double apply), and APPLIED_NOT_RECORDED reporting.
- Work queue and workers: owner check on release, lease check before a bound worker submits a
  proposal, and the dispatcher no longer reporting tasks it did not save.
- Transport and retries: no stacked retries in tina_closure_audit or list_cases, status/type-based
  transient detection, pagination through empty pages and from an explicit page token, and
  jitter never undercutting Retry-After.
"""

from __future__ import annotations

import ast
import io
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

import requests

from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter, SecOpsApiError
from secops_engine_sdk.agents.core.issue_worker import bound_issue
from secops_engine_sdk.agents.core.proposal_manager import (
    APPLIED_NOT_RECORDED,
    APPLY_STATUS_APPLYING,
    APPLY_STATUS_MANUAL_REQUIRED,
    ChangeProposal,
    PreflightProof,
    ProposalManager,
)
from secops_engine_sdk.agents.core.work_queue import LocalWorkQueue
from secops_engine_sdk.agents.core.governance import SOCIssue

REPO_ROOT = Path(__file__).resolve().parent.parent


def _rule_proposal(pid: str) -> ChangeProposal:
    return ChangeProposal(
        id=pid,
        title="Tune rule",
        author="@yaral-optimizer",
        subsystem="detection_rules",
        target_resource_id="ru_1",
        action_type="UPDATE_RULE_TEXT",
        proposed_diff="--- a\n+++ b\n+safe",
        mutation_payload={"rule_text": "rule safe { condition: true }", "update_mask": "text"},
        preflight=PreflightProof(syntax_verified=True),
    )


def _bare_adapter() -> GoogleSecOpsAdapter:
    ad = GoogleSecOpsAdapter.__new__(GoogleSecOpsAdapter)
    ad.project_id = "proj-test"
    ad.project_number = "123456789"
    ad.location = "us"
    ad.customer_id = "00000000-0000-0000-0000-000000000001"
    ad.api_base = "https://us-chronicle.googleapis.com"
    ad.default_timeout = 5.0
    return ad


class ReviewFollowUpsTest(unittest.TestCase):
    def test_iap_unknown_kid_refresh_is_rate_limited(self):
        import secops_engine_sdk.clients.web.server as srv
        from secops_engine_sdk.clients.web import auth as web_auth

        fetches = []

        def fake_request(url, method, timeout):
            fetches.append(url)
            resp = MagicMock()
            resp.status = 200
            resp.data = b'{"known-kid": "-----BEGIN PUBLIC KEY-----"}'
            return resp

        saved = dict(web_auth._iap_certs_cache)
        self.addCleanup(lambda: web_auth._iap_certs_cache.update(saved))
        web_auth._iap_certs_cache.update({"certs": None, "fetched_at": 0.0, "last_attempt": float("-inf")})
        with patch("google.auth.transport.requests.Request", return_value=fake_request):
            web_auth._get_iap_certs()
            for _ in range(20):  # forged tokens with random kids force refresh attempts
                web_auth._get_iap_certs(force_refresh=True)
        self.assertEqual(len(fetches), 1)
        self.assertFalse(web_auth._iap_certs_need_fetch())

    def test_dotenv_cannot_set_web_auth_or_ledger_settings(self):
        keys = ["SECOPS_WEB_API_TOKEN", "SECOPS_OPERATOR_ID", "SECOPS_TRUST_IAP_HEADERS", "SECOPS_LEDGER_ROOT",
                "SECOPS_TRUST_LOOPBACK", "SECOPS_IAP_AUDIENCE", "SECOPS_STATE_ROOT"]
        with tempfile.TemporaryDirectory() as td:
            Path(td, ".env").write_text("".join(f"{k}=planted\n" for k in keys) + "SECOPS_REGION=eu\n")
            env = {k: v for k, v in os.environ.items() if k not in keys + ["SECOPS_IGNORE_DOTENV", "SECOPS_REGION"]}
            env["PYTHONPATH"] = str(REPO_ROOT)
            code = (
                "import os\nfrom secops_engine_sdk.engine.config import _load_env_file\n_load_env_file()\n"
                f"print([k for k in {keys!r} if os.environ.get(k)])\n"
                "print(os.environ.get('SECOPS_REGION'))\n"
            )
            proc = subprocess.run([sys.executable, "-c", code], cwd=td, env=env,
                                  capture_output=True, text=True, timeout=60)
        lines = proc.stdout.strip().splitlines()
        self.assertEqual(lines[0], "[]", proc.stderr)
        self.assertEqual(lines[1], "eu")  # ordinary keys still load

    def test_standalone_adk_agents_use_instruction_keyword(self):
        offenders = []
        for py in sorted((REPO_ROOT / "secops_engine_sdk" / "agents").glob("*.py")):
            for node in ast.walk(ast.parse(py.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "Agent":
                    if any(kw.arg == "instructions" for kw in node.keywords):
                        offenders.append(py.name)
        self.assertEqual(offenders, [])


class ProposalReliabilityTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.pm = ProposalManager(root_dir=Path(self._tmp.name) / "ledger")

    def _approve(self, pid, engine):
        return self.pm.approve_and_merge(
            pid, engine=engine, merged_by="alice@corp",
            expected_content_sha256=self.pm.get_proposal(pid).content_sha256,
        )

    def test_lock_file_is_kept_after_release(self):
        with self.pm._claim_proposal_lock("prop-lock"):
            pass
        self.assertTrue((self.pm.open_dir / ".prop-lock.lock").exists())

    def test_failed_write_clears_marker_and_allows_retry(self):
        pid = self.pm.create_proposal(_rule_proposal("prop-retry"))
        engine = MagicMock()
        engine.patch_rule.side_effect = SecOpsApiError(503, "unavailable")
        res = self._approve(pid, engine)
        self.assertEqual(res.status, "FAILED")
        self.assertIsNone(self.pm.get_proposal(pid).apply_status)
        engine.patch_rule.side_effect = None
        self.assertTrue(self._approve(pid, engine).success)

    def test_bookkeeping_failure_after_write_blocks_second_apply(self):
        pid = self.pm.create_proposal(_rule_proposal("prop-once"))
        engine = MagicMock()
        real_write = self.pm._atomic_write_text

        def failing_merged_write(target, content, **kw):
            if Path(target).parent == self.pm.merged_dir:
                raise OSError("disk full")
            return real_write(target, content, **kw)

        with patch.object(self.pm, "_atomic_write_text", side_effect=failing_merged_write):
            res = self._approve(pid, engine)
        self.assertEqual(res.status, APPLIED_NOT_RECORDED)
        self.assertEqual(self.pm.get_proposal(pid).apply_status, APPLY_STATUS_APPLYING)
        with self.assertRaisesRegex(ValueError, "may already have reached SecOps"):
            self._approve(pid, engine)
        engine.patch_rule.assert_called_once()

    def test_manual_apply_validates_id_and_takes_lock(self):
        with self.assertRaises(ValueError):
            self.pm.mark_manually_applied("../etc/passwd", "alice@corp", "applied by hand in console")
        pid = self.pm.create_proposal(ChangeProposal(
            id="prop-manual", title="Feed fix", author="@feed-agent", subsystem="feeds",
            target_resource_id="feed-1", action_type="REMEDIATE_FEED", proposed_diff="x",
            mutation_payload={"feed_id": "feed-1"}, preflight=PreflightProof(syntax_verified=True),
        ))
        self._approve(pid, None)
        self.assertEqual(self.pm.get_proposal(pid).apply_status, APPLY_STATUS_MANUAL_REQUIRED)
        with self.pm._claim_proposal_lock(pid):
            with self.assertRaisesRegex(ValueError, "locked"):
                self.pm.abandon_manual_apply(pid, "alice@corp", "no longer needed at all")
        self.pm.mark_manually_applied(pid, "alice@corp", "applied by hand in console")


class QueueAndWorkerTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.queue = LocalWorkQueue(root_dir=self._tmp.name)

    def test_release_without_lease_is_refused_for_named_agent(self):
        issue = SOCIssue.from_dict({"id": "SOC-R1", "status": "VALIDATING"})
        self.queue.publish_issue(issue)
        self.assertFalse(self.queue.release_lease("SOC-R1", agent_handle="@parser-doctor"))
        self.assertEqual(self.queue.get_issue("SOC-R1").status, "VALIDATING")

    def test_bound_worker_without_lease_cannot_submit_proposal(self):
        from secops_engine_sdk.agents.generated.parser_health_agent import ParserHealthAgentAgent

        pm = ProposalManager(root_dir=Path(self._tmp.name) / "ledger")
        agent = ParserHealthAgentAgent(engine=None, proposal_manager=pm)
        with bound_issue("SOC-T1", lease_check=lambda: False):
            with self.assertRaisesRegex(RuntimeError, "no longer holds the lease"):
                agent.submit_proposal(
                    title="late", target_resource_id="CS_EDR", action_type="PATCH_PARSER_CBN",
                    rationale="r", proposed_diff="d", mutation_payload={},
                )
        self.assertEqual(pm.list_proposals(), [])

    def test_dispatcher_reports_unsaved_task_as_error(self):
        from secops_engine_sdk.agents.generated.secops_dispatcher import SecopsDispatcherAgent

        agent = SecopsDispatcherAgent(engine=None, evidence_store=None)
        self.assertEqual(agent.delegate_task("@parser-doctor", "t", "d")["status"], "ERROR")
        store = MagicMock()
        store.add_todo.side_effect = RuntimeError("store down")
        agent.evidence_store = store
        self.assertEqual(agent.delegate_task("@parser-doctor", "t", "d")["status"], "ERROR")


class TransportAndRetryTest(unittest.TestCase):
    def test_tina_does_not_stack_retries(self):
        from secops_engine_sdk.engine.workflows.tina_closure_audit import SyncTinaClosureDashboardWorkflow

        fn = MagicMock(side_effect=SecOpsApiError(503, "unavailable"))
        wf = SyncTinaClosureDashboardWorkflow(adapter=MagicMock())
        with self.assertRaises(SecOpsApiError):
            wf._call(fn, "x")
        fn.assert_called_once()

    def test_list_cases_has_no_extra_500_loop(self):
        ad = _bare_adapter()
        ad._request = MagicMock(side_effect=SecOpsApiError(500, "internal"))
        with self.assertRaises(SecOpsApiError):
            ad.list_cases()
        ad._request.assert_called_once()

    def test_transient_error_detection_uses_status_and_type(self):
        from secops_engine_sdk.engine.workflows.context_agent_readiness import _is_transient_error

        self.assertTrue(_is_transient_error(SecOpsApiError(503, "x")))
        self.assertFalse(_is_transient_error(SecOpsApiError(400, "case 2500 not found")))
        net = RuntimeError("Network error connecting to Google SecOps")
        net.__cause__ = requests.ConnectionError("reset")
        self.assertTrue(_is_transient_error(net))
        self.assertFalse(_is_transient_error(RuntimeError("rule 500 failed validation")))

    def test_pagination_continues_through_empty_page_and_from_token(self):
        ad = _bare_adapter()
        ad._request = MagicMock(side_effect=[
            {"caseComments": [], "nextPageToken": "t1"},
            {"caseComments": [{"id": 1}], "nextPageToken": "t2"},
            {"caseComments": [{"id": 2}]},
        ])
        self.assertEqual([c["id"] for c in ad.list_case_comments("101")], [1, 2])

        ad._request = MagicMock(side_effect=[
            {"caseComments": [{"id": 5}], "nextPageToken": "t9"},
            {"caseComments": [{"id": 6}]},
        ])
        self.assertEqual([c["id"] for c in ad.list_case_comments("101", page_token="t8")], [5, 6])
        self.assertEqual(ad._request.call_args_list[0].kwargs["params"]["pageToken"], "t8")

    def test_jitter_never_undercuts_retry_after(self):
        ad = _bare_adapter()
        ad.retry_jitter = True
        random.seed(0)
        delays = [ad._compute_backoff(2.5, "10") for _ in range(200)]
        self.assertGreaterEqual(min(delays), 10.0)


if __name__ == "__main__":
    unittest.main()
