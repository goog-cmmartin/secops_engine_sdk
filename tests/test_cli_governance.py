"""Phase 4b: CLI operator identity, `secops proposals`, web/CLI parity, and `secops fleet run`."""

import argparse
import contextlib
import io
import json
import os
import sys
import threading
import unittest
from unittest import mock

from secops_engine_sdk.agents.core.proposal_manager import ChangeProposal, PreflightProof
from secops_engine_sdk.agents.runtime import identity as identity_mod
from secops_engine_sdk.agents.runtime.identity import (
    OperatorIdentityError,
    resolve_cli_operator,
)


def _adc(email: str):
    return lambda: email


def _adc_fails():
    raise OperatorIdentityError("no ADC")


class OperatorIdentityOffline(unittest.TestCase):
    def test_flag_then_env_then_adc(self) -> None:
        env = {"SECOPS_OPERATOR_ID": "env-operator"}
        self.assertEqual(resolve_cli_operator("flag-op", env, _adc("a@x.com")).source, "flag")
        self.assertEqual(resolve_cli_operator(None, env, _adc("a@x.com")).operator_id, "env-operator")
        adc = resolve_cli_operator(None, {}, _adc("alice@example.com"))
        self.assertEqual((adc.operator_id, adc.source, adc.label), ("alice@example.com", "adc", "verified via ADC"))

    def test_agent_handles_refused_from_every_source(self) -> None:
        for args in (("@agent", {}, _adc("a@x.com")),
                     (None, {"SECOPS_OPERATOR_ID": "@agent"}, _adc("a@x.com")),
                     (None, {}, _adc("@agent"))):
            with self.subTest(args=args[:2]), self.assertRaises(OperatorIdentityError):
                resolve_cli_operator(*args)

    def test_no_identity_refuses_without_fallback(self) -> None:
        with self.assertRaises(OperatorIdentityError) as ctx:
            resolve_cli_operator(None, {}, _adc_fails)
        self.assertIn("--operator", str(ctx.exception))

    def test_whitespace_identity_refused(self) -> None:
        with self.assertRaises(OperatorIdentityError):
            resolve_cli_operator("two words", {}, _adc("a@x.com"))

    def test_adc_requires_verified_email(self) -> None:
        class _Creds:
            token = "secret-access-token-value"

            def refresh(self, request):
                return None

        responses = [{"email": "bob@example.com", "email_verified": "true"},
                     {"email": "bob@example.com", "email_verified": "false"},
                     {"scope": "x"}]
        for info in responses:
            body = io.BytesIO(json.dumps(info).encode())
            with self.subTest(info=info), \
                    mock.patch("google.auth.default", return_value=(_Creds(), "p")), \
                    mock.patch.object(identity_mod.urllib.request, "urlopen",
                                      return_value=contextlib.nullcontext(body)) as urlopen:
                if info.get("email_verified") == "true":
                    self.assertEqual(identity_mod.adc_verified_email(), "bob@example.com")
                    req = urlopen.call_args.args[0]
                    self.assertEqual(req.get_method(), "POST")
                    self.assertNotIn("secret-access-token-value", req.full_url)  # token in the body, not the URL
                    self.assertIn(b"secret-access-token-value", req.data)
                else:
                    with self.assertRaises(OperatorIdentityError):
                        identity_mod.adc_verified_email()


def _cli(argv, env=None):
    """Runs the secops CLI in-process; returns (exit_code, stdout, stderr)."""
    from secops_engine_sdk.clients.cli import secops

    out, err = io.StringIO(), io.StringIO()
    code = 0
    with mock.patch.object(sys, "argv", ["secops", *argv]), \
            mock.patch.dict(os.environ, env or {}, clear=False), \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            secops.main()
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
    return code, out.getvalue(), err.getvalue()


class ProposalsCliOffline(unittest.TestCase):
    """Uses the web server's runtime, so web and CLI act on the same ledger and chat store."""

    @classmethod
    def setUpClass(cls) -> None:
        from secops_engine_sdk.clients.web import server

        cls.server = server
        cls.rt = server.runtime
        cls._build = mock.patch("secops_engine_sdk.agents.runtime.SecOpsRuntime.build", return_value=cls.rt)
        cls._build.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._build.stop()

    def setUp(self) -> None:
        self.created = []

    def tearDown(self) -> None:
        pm = self.rt.proposal_manager
        for pid in self.created:
            for d in (pm.open_dir, pm.merged_dir, pm.rejected_dir):
                (d / f"{pid}.md").unlink(missing_ok=True)

    def _proposal(self, target: str = "WINEVTLOG") -> str:
        pid = self.rt.proposal_manager.create_proposal(ChangeProposal(
            id="",
            title=f"CLI governance check {target}",
            author="@parser-doctor",
            subsystem="parsers",
            target_resource_id=target,
            action_type="PATCH_PARSER_CBN",  # manual apply: no SecOps write on approve
            mutation_payload={"log_type": target, "cbn_snippet": "filter {}"},
            preflight=PreflightProof(syntax_verified=True),
        ))
        self.created.append(pid)
        return pid

    def _sha(self, pid: str) -> str:
        return self.rt.proposal_manager.get_proposal(pid).content_sha256

    def _cards(self, pid: str):
        msgs = self.rt.chat_store.list_messages("general", "rule-proposals")
        return [m for m in msgs if getattr(m, "proposal_id", None) == pid]

    def test_list_and_show_print_the_digest(self) -> None:
        pid = self._proposal()
        code, out, _ = _cli(["proposals", "list", "--status", "open", "--json"])
        self.assertEqual(code, 0)
        self.assertIn(pid, [r["id"] for r in json.loads(out)])
        code, out, _ = _cli(["proposals", "show", pid])
        self.assertEqual(code, 0)
        self.assertIn(self._sha(pid), out)
        self.assertIn(f"secops proposals approve {pid} --sha256 {self._sha(pid)}", out)

    def test_approve_requires_identity(self) -> None:
        pid = self._proposal()
        with mock.patch.object(identity_mod, "adc_verified_email", side_effect=OperatorIdentityError("none")):
            code, _, err = _cli(["proposals", "approve", pid, "--sha256", self._sha(pid)],
                                env={"SECOPS_OPERATOR_ID": ""})
        self.assertEqual(code, 2)
        self.assertIn("No operator identity", err)
        self.assertEqual(self.rt.proposal_manager.get_proposal(pid).status, "OPEN")

    def test_agent_operator_refused(self) -> None:
        pid = self._proposal()
        code, _, err = _cli(["proposals", "approve", pid, "--sha256", self._sha(pid), "--operator", "@yaral-optimizer"])
        self.assertEqual(code, 2)
        self.assertIn("Agent handles", err)
        self.assertEqual(self.rt.proposal_manager.get_proposal(pid).status, "OPEN")

    def test_wrong_digest_refused_and_proposal_stays_open(self) -> None:
        pid = self._proposal()
        code, _, _ = _cli(["proposals", "approve", pid, "--sha256", "0" * 64, "--operator", "alice"])
        self.assertNotEqual(code, 0)
        self.assertEqual(self.rt.proposal_manager.get_proposal(pid).status, "OPEN")

    def test_web_and_cli_approval_produce_the_same_state_and_card(self) -> None:
        from fastapi.testclient import TestClient
        from secops_engine_sdk.clients.web import auth as web_auth

        web_pid, cli_pid = self._proposal("WEB_LOGTYPE"), self._proposal("CLI_LOGTYPE")
        with mock.patch.dict(os.environ, {"SECOPS_OPERATOR_ID": "alice", "SECOPS_TRUST_IAP_HEADERS": ""}):
            client = TestClient(self.server.app, headers={"X-SecOps-Token": web_auth.WEB_API_TOKEN})
            resp = client.post(f"/api/proposals/{web_pid}/approve",
                               json={"expected_content_sha256": self._sha(web_pid)})
        self.assertEqual(resp.status_code, 200, resp.text)
        code, out, err = _cli(["proposals", "approve", cli_pid, "--sha256", self._sha(cli_pid),
                               "--operator", "alice", "--json"])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["operator_source"], "asserted via --operator")

        web_p = self.rt.proposal_manager.get_proposal(web_pid)
        cli_p = self.rt.proposal_manager.get_proposal(cli_pid)
        for field in ("status", "apply_status", "merged_by", "required_tier"):
            with self.subTest(field=field):
                self.assertEqual(getattr(web_p, field), getattr(cli_p, field))
        self.assertEqual(resp.json()["status"], json.loads(out)["status"])

        web_card, cli_card = self._cards(web_pid)[-1], self._cards(cli_pid)[-1]
        ignore = {"proposal_id", "title", "target_resource_id", "commit_hash"}
        self.assertEqual({k: v for k, v in web_card.widget.items() if k not in ignore},
                         {k: v for k, v in cli_card.widget.items() if k not in ignore})
        self.assertIn("**Approved By**: alice\n", web_card.content)
        self.assertIn("**Approved By**: alice (asserted via --operator)\n", cli_card.content)

    def test_second_approval_is_a_clear_conflict(self) -> None:
        pid = self._proposal()
        sha = self._sha(pid)
        self.assertEqual(_cli(["proposals", "approve", pid, "--sha256", sha, "--operator", "alice"])[0], 0)
        code, _, err = _cli(["proposals", "approve", pid, "--sha256", sha, "--operator", "bob"])
        self.assertEqual(code, 4, err)
        self.assertEqual(self.rt.proposal_manager.get_proposal(pid).merged_by, "alice")

    def test_reject_and_mark_applied(self) -> None:
        rejected = self._proposal("REJECT_ME")
        code, _, err = _cli(["proposals", "reject", rejected, "--reason", "not needed", "--operator", "alice"])
        self.assertEqual(code, 0, err)
        self.assertEqual(self.rt.proposal_manager.get_proposal(rejected).status, "REJECTED")

        manual = self._proposal("APPLY_ME")
        self.assertEqual(_cli(["proposals", "approve", manual, "--sha256", self._sha(manual), "--operator", "alice"])[0], 0)
        code, _, err = _cli(["proposals", "mark-applied", manual, "--note", "applied in console", "--operator", "alice"])
        self.assertEqual(code, 0, err)
        self.assertEqual(self.rt.proposal_manager.get_proposal(manual).applied_by, "alice")


class FleetRunOffline(unittest.TestCase):
    def test_starts_and_stops_and_restores_signal_handlers(self) -> None:
        import signal

        from secops_engine_sdk.clients.cli.commands.governance import run_fleet_cli

        calls = []

        class _Runtime:
            fleet = {"@a": object()}
            engine_connected = False
            state_root = "/tmp/x"

            def prepare(self):
                calls.append("prepare")

            def start(self):
                calls.append("start")

            def stop(self):
                calls.append("stop")

        before = signal.getsignal(signal.SIGTERM)
        run_fleet_cli(argparse.Namespace(duration=0.05), runtime_factory=_Runtime)
        self.assertEqual(calls, ["prepare", "start", "stop"])
        self.assertIs(signal.getsignal(signal.SIGTERM), before)

    def test_stop_event_ends_the_run(self) -> None:
        from secops_engine_sdk.clients.cli.commands.governance import run_fleet_cli

        stopped = threading.Event()

        class _Runtime:
            fleet: dict = {}
            engine_connected = False
            state_root = "/tmp/x"

            def prepare(self):
                pass

            def start(self):
                stopped.set()

            def stop(self):
                pass

        event = threading.Event()
        threading.Timer(0.05, event.set).start()
        run_fleet_cli(argparse.Namespace(duration=None), runtime_factory=_Runtime, stop_event=event)
        self.assertTrue(stopped.is_set())


class FleetRunRealSchedulerOffline(unittest.TestCase):
    def test_real_scheduler_runs_on_an_event_loop(self) -> None:
        """Regression: FleetScheduler.start() needs a running asyncio loop (no web server here)."""
        import tempfile
        from pathlib import Path

        from secops_engine_sdk.agents.runtime import SecOpsRuntime
        from secops_engine_sdk.clients.cli.commands.governance import run_fleet_cli

        with tempfile.TemporaryDirectory() as tmp:
            rt = SecOpsRuntime.build(state_root=Path(tmp))
            rt.fleet_scheduler._schedules = {}  # no agent patrols in a unit test
            seen = {}
            real_start, real_stop = rt.fleet_scheduler.start, rt.fleet_scheduler.stop

            def start():
                real_start()
                seen["task"] = rt.fleet_scheduler._task

            def stop():
                real_stop()
                seen["running_after_stop"] = rt.fleet_scheduler._running

            rt.fleet_scheduler.start, rt.fleet_scheduler.stop = start, stop
            run_fleet_cli(argparse.Namespace(duration=0.2), runtime_factory=lambda: rt)
            self.assertIsNotNone(seen.get("task"))
            self.assertFalse(seen["running_after_stop"])


if __name__ == "__main__":
    unittest.main()
