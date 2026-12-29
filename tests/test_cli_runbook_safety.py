"""Hermetic checks that `secops runbook run case-ai-triage` cannot mutate a case by default."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent


class CliRunbookSafetyTest(unittest.TestCase):
    def _run_cli(self, *args: str) -> subprocess.CompletedProcess:
        env = {**os.environ, "SECOPS_IGNORE_DOTENV": "1", "SECOPS_DISABLE_FIRESTORE": "1"}
        return subprocess.run(
            [sys.executable, "-m", "secops_engine_sdk.clients.cli.secops", "runbook", "run", "case-ai-triage", *args],
            cwd=REPO_ROOT, env=env, capture_output=True, text=True, timeout=120,
        )

    def test_case_id_is_required(self):
        proc = self._run_cli()
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("--case-id is required", proc.stderr)

    def test_force_escalate_requires_apply(self):
        proc = self._run_cli("--case-id", "123", "--force-escalate")
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("--force-escalate requires --apply", proc.stderr)

    def test_defaults_to_dry_run_and_apply_opts_in(self):
        import secops_engine_sdk.clients.cli.secops as cli

        calls = []

        def _capture(**kwargs):
            calls.append(kwargs)

        with mock.patch(
            "secops_engine_sdk.runbooks.incident_response.autonomous_case_ai_triage.run_autonomous_case_ai_triage",
            side_effect=_capture,
        ):
            for argv in (["runbook", "run", "case-ai-triage", "--case-id", "123"],
                         ["runbook", "run", "case-ai-triage", "--case-id", "123", "--apply"]):
                with mock.patch.object(sys, "argv", ["secops", *argv]):
                    cli.main()
        self.assertEqual([c["dry_run"] for c in calls], [True, False])
        self.assertTrue(all(c["case_id"] == "123" for c in calls))
        self.assertFalse(any(c["force_escalate"] for c in calls))


if __name__ == "__main__":
    unittest.main()
