"""Parser lifecycle writes (parser.create/copy/activate/deactivate/delete): safety checks,
validation waiting, fallback reporting, adapter request shapes, capability metadata (writes
excluded from the default agent toolset) and the `secops parser ...` CLI verbs."""

import argparse
import base64
import io
import json
import unittest
from contextlib import redirect_stdout
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

from secops_engine_sdk.adapters import GoogleSecOpsAdapter
from secops_engine_sdk.engine.domain import ParserWriteResult
from secops_engine_sdk.engine.workflows.parser_lifecycle import ParserLifecycleWorkflow, normalize_parser_id

LT = "CUSTOM_CSV_LOG"
REPORT = "projects/p/locations/us/instances/i/logTypes/X/parsers/{}/validationReports/r1"


class FakeServer:
    """In-memory model of the behaviour verified live (see parser_lifecycle module docstring)."""

    def __init__(self) -> None:
        self.parsers: Dict[str, Dict[str, Any]] = {}
        self.listed: set = set()  # parsers visible to list (CUSTOM_CSV_LOG ones were not)
        self.calls: List[tuple] = []
        self.next_id = 100
        self.validation_polls_needed = 1
        self.reports: Dict[str, Dict[str, Any]] = {}

    def add(self, pid: str, type_: str, state: str, listed: bool = True, **extra: Any) -> None:
        self.parsers[pid] = {"name": f"projects/p/logTypes/{LT}/parsers/{pid}", "type": type_, "state": state, **extra}
        if listed:
            self.listed.add(pid)

    # adapter surface used by the workflow
    def get_parser(self, log_type: str, parser_id: str) -> Dict[str, Any]:
        self.calls.append(("get", parser_id))
        p = self.parsers.get(parser_id)
        if p is None:
            raise ValueError("not found")
        if p.get("validationStage") in ("NEW", "VALIDATING"):
            p["_polls"] = p.get("_polls", 0) + 1
            if p["_polls"] > self.validation_polls_needed:
                ok = "invalid" not in p["_code"]
                p["validationStage"] = "PASSED" if ok else "FAILED"
                p["validationReport"] = REPORT.format(parser_id)
                self.reports[p["validationReport"]] = (
                    {"verdict": "PASS"} if ok else {"verdict": "FAIL", "error": {"parsingErrors": ["err/0"]}})
        return dict(p)

    def list_parsers(self, log_type: str = "-", page_size: int = 1000) -> Dict[str, Any]:
        self.calls.append(("list", log_type))
        return {"parsers": [dict(p) for pid, p in self.parsers.items() if pid in self.listed]}

    def get_parser_validation_report(self, name: str) -> Dict[str, Any]:
        self.calls.append(("report", name))
        return self.reports[name]

    def create_parser(self, log_type: str, cbn_b64: str, validated_on_empty_logs: bool = True) -> Dict[str, Any]:
        self.calls.append(("create", log_type, validated_on_empty_logs))
        pid = str(self.next_id)
        self.next_id += 1
        self.add(pid, "CUSTOM", "INACTIVE", listed=False, validationStage="NEW",
                 _code=base64.b64decode(cbn_b64).decode())
        return dict(self.parsers[pid])

    def copy_parser(self, log_type: str, parser_id: str) -> Dict[str, Any]:
        self.calls.append(("copy", parser_id))
        pid = str(self.next_id)
        self.next_id += 1
        self.add(pid, "CUSTOM", "ACTIVE")
        return dict(self.parsers[pid])

    def activate_parser(self, log_type: str, parser_id: str) -> Dict[str, Any]:
        self.calls.append(("activate", parser_id))
        for p in self.parsers.values():
            if p["type"] == "CUSTOM" and p["state"] == "ACTIVE":
                p["state"] = "INACTIVE"
        self.parsers[parser_id]["state"] = "ACTIVE"
        return {}

    def deactivate_parser(self, log_type: str, parser_id: str) -> Dict[str, Any]:
        self.calls.append(("deactivate", parser_id))
        self.parsers[parser_id]["state"] = "INACTIVE"
        return {}

    def delete_parser(self, log_type: str, parser_id: str, force: bool = False) -> Dict[str, Any]:
        self.calls.append(("delete", parser_id, force))
        del self.parsers[parser_id]
        return {}


def _wf(server: Optional[FakeServer] = None, run_wf: Any = None):
    server = server or FakeServer()
    clock = {"t": 0.0}

    def sleep(s: float) -> None:
        clock["t"] += s

    wf = ParserLifecycleWorkflow(server, sleep=sleep, clock=lambda: clock["t"], run_parser_workflow=run_wf)
    return wf, server


def _writes(server: FakeServer) -> List[tuple]:
    return [c for c in server.calls if c[0] in ("create", "copy", "activate", "deactivate", "delete")]


class Inputs(unittest.TestCase):
    def test_parser_id_normalization(self) -> None:
        self.assertEqual(normalize_parser_id("123"), "123")
        self.assertEqual(normalize_parser_id(f"projects/p/logTypes/{LT}/parsers/456"), "456")
        for bad in ("", "a/b", "1@v_2", " 1 2", None, True):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                normalize_parser_id(bad)

    def test_log_type_required(self) -> None:
        wf, server = _wf()
        for bad in ("", "-", None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                wf.create(bad, "filter {}")  # type: ignore[arg-type]
        self.assertEqual(_writes(server), [])


class Create(unittest.TestCase):
    def test_waits_for_validation_and_reports_pass(self) -> None:
        wf, server = _wf()
        r = wf.create(LT, "filter { ok }")
        self.assertIsInstance(r, ParserWriteResult)
        self.assertEqual((r.action, r.state, r.validation_stage, r.validation_verdict), ("create", "INACTIVE", "PASSED", "PASS"))
        self.assertEqual(server.calls[0], ("create", LT, True))
        self.assertNotIn("_code", r.raw.get("cbn", ""))
        self.assertTrue(any("Keep this parser ID" in w for w in r.warnings))

    def test_failed_validation_is_reported(self) -> None:
        wf, _ = _wf()
        r = wf.create(LT, "filter { invalid }")
        self.assertEqual((r.validation_stage, r.validation_verdict, r.validation_errors), ("FAILED", "FAIL", ["err/0"]))
        self.assertTrue(any("FAILED" in w for w in r.warnings))

    def test_no_wait_and_timeout(self) -> None:
        wf, server = _wf()
        r = wf.create(LT, "filter { ok }", wait_for_validation=False, validated_on_empty_logs=False)
        self.assertEqual((r.validation_stage, server.calls[0]), ("NEW", ("create", LT, False)))
        server.validation_polls_needed = 10**6
        r = wf.create(LT, "filter { ok }", timeout_s=3)
        self.assertTrue(any("still" in w for w in r.warnings))

    def test_sample_failure_aborts_before_create(self) -> None:
        run = MagicMock()
        run.execute.return_value = MagicMock(entries=[MagicMock(is_success=False, error_message="bad token")])
        wf, server = _wf(run_wf=run)
        with self.assertRaisesRegex(ValueError, "bad token"):
            wf.create(LT, "filter { x }", sample_logs=["a,b"])
        self.assertEqual(_writes(server), [])
        self.assertEqual(run.execute.call_args.kwargs, {"log_type": LT, "raw_log_text": "a,b", "parser_cbn": "filter { x }"})
        with self.assertRaises(ValueError):
            wf.create(LT, "filter { x }", sample_logs=["x"] * 51)

    def test_sample_success_then_create(self) -> None:
        run = MagicMock()
        run.execute.return_value = MagicMock(entries=[MagicMock(is_success=True)])
        wf, server = _wf(run_wf=run)
        self.assertEqual(wf.create(LT, "filter { ok }", sample_logs=["a", "b"]).validation_verdict, "PASS")
        self.assertEqual(run.execute.call_count, 2)

    def test_rejects_empty_code(self) -> None:
        wf, server = _wf()
        with self.assertRaises(ValueError):
            wf.create(LT, "   ")
        self.assertEqual(_writes(server), [])


class Copy(unittest.TestCase):
    def test_requires_confirmation_and_prebuilt_source(self) -> None:
        server = FakeServer()
        server.add("P", "PREBUILT", "ACTIVE")
        server.add("C1", "CUSTOM", "INACTIVE")
        wf, _ = _wf(server)
        with self.assertRaisesRegex(ValueError, "ACTIVE immediately"):
            wf.copy(LT, "P")
        with self.assertRaisesRegex(ValueError, "only PREBUILT"):
            wf.copy(LT, "C1", confirm_activation=True)
        self.assertEqual(_writes(server), [])
        r = wf.copy(LT, "P", confirm_activation=True)
        self.assertEqual((r.action, r.state, r.previous_active_parser_ids), ("copy", "ACTIVE", ["P"]))
        self.assertTrue(any("replaces prebuilt parser P" in w for w in r.warnings))


class Activate(unittest.TestCase):
    def test_waits_then_activates_and_reports_previous(self) -> None:
        server = FakeServer()
        server.add("OLD", "CUSTOM", "ACTIVE")
        wf, _ = _wf(server)
        new = wf.create(LT, "filter { ok }", wait_for_validation=False).parser_id
        r = wf.activate(LT, new)
        self.assertEqual((r.state, r.validation_verdict, r.previous_active_parser_ids), ("ACTIVE", "PASS", ["OLD"]))
        self.assertEqual(server.parsers["OLD"]["state"], "INACTIVE")

    def test_refuses_failed_validation_unless_forced(self) -> None:
        wf, server = _wf()
        bad = wf.create(LT, "filter { invalid }").parser_id
        with self.assertRaisesRegex(ValueError, "failed validation"):
            wf.activate(LT, bad)
        self.assertNotIn(("activate", bad), server.calls)
        r = wf.activate(LT, bad, force=True)
        self.assertTrue(any("Forced" in w for w in r.warnings))

    def test_refuses_pending_validation_after_timeout(self) -> None:
        wf, server = _wf()
        pid = wf.create(LT, "filter { ok }", wait_for_validation=False).parser_id
        server.validation_polls_needed = 10**6
        with self.assertRaisesRegex(ValueError, "still"):
            wf.activate(LT, pid, timeout_s=2)

    def test_already_active_is_a_no_op(self) -> None:
        server = FakeServer()
        server.add("A", "CUSTOM", "ACTIVE")
        wf, _ = _wf(server)
        r = wf.activate(LT, "A")
        self.assertEqual(_writes(server), [])
        self.assertTrue(any("already ACTIVE" in w for w in r.warnings))

    def test_copy_without_report_can_be_reactivated(self) -> None:
        server = FakeServer()
        server.add("COPY", "CUSTOM", "INACTIVE")  # copies have no validation stage or report
        wf, _ = _wf(server)
        self.assertEqual(wf.activate(LT, "COPY").state, "ACTIVE")


class Deactivate(unittest.TestCase):
    def test_custom_falls_back_to_prebuilt(self) -> None:
        server = FakeServer()
        server.add("P", "PREBUILT", "ACTIVE")
        server.add("C", "CUSTOM", "ACTIVE")
        wf, _ = _wf(server)
        r = wf.deactivate(LT, "C")
        self.assertEqual((r.state, r.fallback_parser_id, r.warnings), ("INACTIVE", "P", []))

    def test_no_prebuilt_requires_force(self) -> None:
        server = FakeServer()
        server.add("C", "CUSTOM", "ACTIVE", listed=False)
        wf, _ = _wf(server)
        with self.assertRaisesRegex(ValueError, "not parsed"):
            wf.deactivate(LT, "C")
        self.assertEqual(_writes(server), [])
        r = wf.deactivate(LT, "C", force=True)
        self.assertIsNone(r.fallback_parser_id)
        self.assertTrue(any("not parsed" in w for w in r.warnings))

    def test_prebuilt_requires_force_and_inactive_is_refused(self) -> None:
        server = FakeServer()
        server.add("P", "PREBUILT", "ACTIVE")
        server.add("I", "CUSTOM", "INACTIVE")
        wf, _ = _wf(server)
        with self.assertRaisesRegex(ValueError, "prebuilt"):
            wf.deactivate(LT, "P")
        with self.assertRaisesRegex(ValueError, "only an ACTIVE parser"):
            wf.deactivate(LT, "I", force=True)
        self.assertEqual(_writes(server), [])

    def test_warns_when_no_prebuilt_reports_active(self) -> None:
        server = FakeServer()
        server.add("P", "PREBUILT", "INACTIVE")
        server.add("C", "CUSTOM", "ACTIVE")
        wf, _ = _wf(server)
        r = wf.deactivate(LT, "C")
        self.assertIsNone(r.fallback_parser_id)
        self.assertTrue(any("No prebuilt parser reports ACTIVE" in w for w in r.warnings))


class Delete(unittest.TestCase):
    def test_active_needs_force_and_prebuilt_is_refused(self) -> None:
        server = FakeServer()
        server.add("A", "CUSTOM", "ACTIVE")
        server.add("I", "CUSTOM", "INACTIVE")
        server.add("P", "PREBUILT", "INACTIVE")
        wf, _ = _wf(server)
        with self.assertRaisesRegex(ValueError, "ACTIVE"):
            wf.delete(LT, "A")
        with self.assertRaisesRegex(ValueError, "prebuilt"):
            wf.delete(LT, "P", force=True)
        r = wf.delete(LT, "I")
        self.assertEqual((r.state, server.calls[-1]), (None, ("delete", "I", False)))
        r = wf.delete(LT, "A", force=True)
        self.assertEqual(server.calls[-1], ("delete", "A", True))
        self.assertTrue(r.warnings)


class AdapterRequests(unittest.TestCase):
    def _ad(self) -> GoogleSecOpsAdapter:
        ad = GoogleSecOpsAdapter.__new__(GoogleSecOpsAdapter)
        ad.project_number, ad.location, ad.customer_id = "123", "us", "cust"
        ad._request = MagicMock(return_value={"name": "x"})
        return ad

    def test_paths_and_bodies(self) -> None:
        ad = self._ad()
        base = "/v1alpha/projects/123/locations/us/instances/cust/logTypes/CUSTOM_CSV_LOG/parsers"
        ad.create_parser(LT, "Zm9v", validated_on_empty_logs=False)
        self.assertEqual(ad._request.call_args.args, ("POST", base))
        self.assertEqual(ad._request.call_args.kwargs["body"], {"cbn": "Zm9v", "validated_on_empty_logs": False})
        for method, suffix in ((ad.copy_parser, ":copy"), (ad.activate_parser, ":activate"),
                               (ad.deactivate_parser, ":deactivate")):
            method(LT, "77")
            self.assertEqual(ad._request.call_args.args, ("POST", f"{base}/77{suffix}"))
            self.assertEqual(ad._request.call_args.kwargs["body"], {})
        ad.delete_parser(LT, "77")
        self.assertEqual((ad._request.call_args.args, ad._request.call_args.kwargs["params"]), (("DELETE", f"{base}/77"), None))
        ad.delete_parser(LT, "77", force=True)
        self.assertEqual(ad._request.call_args.kwargs["params"], {"force": "true"})

    def test_rejects_bad_segments_and_report_names(self) -> None:
        ad = self._ad()
        with self.assertRaises(ValueError):
            ad.activate_parser(LT, "../x")
        for bad in ("http://evil/x", "projects/p/x", "projects/p/parsers/1/validationReports/../x",
                    "parsers/1/validationReports/r"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ad.get_parser_validation_report(bad)
        ad.get_parser_validation_report(REPORT.format(1))
        self.assertEqual(ad._request.call_args.args, ("GET", "/v1alpha/" + REPORT.format(1)))


def _engine():
    from secops_engine_sdk import SecOpsEngine
    from secops_engine_sdk.engine.registry import WorkflowRegistry

    return SecOpsEngine(adapter=object(), custom_registry=WorkflowRegistry())


class Capabilities(unittest.TestCase):
    IDS = {"parser.create": "create_parser", "parser.copy": "copy_parser", "parser.activate": "activate_parser",
           "parser.deactivate": "deactivate_parser", "parser.delete": "delete_parser"}

    def test_metadata_marks_writes(self) -> None:
        reg = _engine().registry
        for cap_id, mcp in self.IDS.items():
            cap = reg.get(cap_id)
            with self.subTest(cap_id=cap_id):
                self.assertEqual((cap.kind, cap.mcp_tool_name), ("primitive", mcp))
                self.assertTrue(cap.side_effects)

    def test_excluded_from_default_agent_toolset(self) -> None:
        from secops_engine_sdk.engine.agent_tools import build_registry_toolset

        names = {getattr(t, "__name__", "") for t in build_registry_toolset(_engine())}
        self.assertFalse(names & set(self.IDS.values()))

    def test_facade_forwards(self) -> None:
        engine = _engine()
        rec = MagicMock()
        engine._wf_cache["_parser_lifecycle_wf"] = rec
        engine.copy_parser(LT, "P", confirm_activation=True)
        self.assertEqual(rec.copy.call_args.kwargs, {"log_type": LT, "parser_id": "P", "confirm_activation": True})
        engine.deactivate_parser(LT, "C", force=True)
        self.assertEqual(rec.deactivate.call_args.kwargs, {"log_type": LT, "parser_id": "C", "force": True})


class Cli(unittest.TestCase):
    def _run(self, argv: List[str], method: str, result: Any = None, error: Optional[Exception] = None):
        from secops_engine_sdk.clients.cli.commands import ingestion as cli

        parser = argparse.ArgumentParser()
        cli.add_parser_parser(parser.add_subparsers(dest="command"))
        args = parser.parse_args(argv)
        engine = MagicMock()
        getattr(engine, method).return_value = result
        if error:
            getattr(engine, method).side_effect = error
        out = io.StringIO()
        with patch.object(cli, "make_engine", return_value=engine), redirect_stdout(out):
            cli.run_parser_cli(args)
        return out.getvalue(), getattr(engine, method).call_args

    def test_copy_passes_confirmation_and_prints(self) -> None:
        res = ParserWriteResult(action="copy", log_type=LT, parser_id="9", parser_type="CUSTOM", state="ACTIVE",
                                previous_active_parser_ids=["P"], warnings=["replaces prebuilt"])
        text, call = self._run(["parser", "copy", LT, "P", "--yes"], "copy_parser", res)
        self.assertEqual(call.kwargs, {"confirm_activation": True})
        for expected in ("[COPY]", "CUSTOM / ACTIVE", "Previously active: P", "replaces prebuilt"):
            self.assertIn(expected, text)

    def test_force_flags_and_json(self) -> None:
        res = ParserWriteResult(action="deactivate", log_type=LT, parser_id="9", state="INACTIVE", fallback_parser_id="P")
        text, call = self._run(["parser", "deactivate", LT, "9", "--force", "--json"], "deactivate_parser", res)
        self.assertEqual(call.kwargs, {"force": True})
        row = json.loads(text)
        self.assertEqual((row["fallback_parser_id"], row["state"]), ("P", "INACTIVE"))
        self.assertNotIn("raw", row)

    def test_refusal_exits_2(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            self._run(["parser", "delete", LT, "9"], "delete_parser", error=ValueError("is ACTIVE"))
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
