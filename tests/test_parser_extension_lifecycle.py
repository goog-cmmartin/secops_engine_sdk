"""Parser extension writes (parser.extensions.create/activate/delete) and parser.create's
validation_skipped: JavaScript refusal, dry run, validation waiting and error messages,
activation/archive semantics, delete, ID preservation on failure, adapter shapes,
capability metadata and CLI verbs. The fake server models behaviour verified live."""

import argparse
import base64
import io
import json
import unittest
from contextlib import redirect_stdout
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

from secops_engine_sdk.adapters import GoogleSecOpsAdapter
from secops_engine_sdk.engine.domain import ParserExtensionWriteResult
from secops_engine_sdk.engine.workflows.parser_extension_lifecycle import (
    ParserExtensionLifecycleWorkflow,
    normalize_extension_id,
    uses_code_filter,
)
from secops_engine_sdk.engine.workflows.parser_lifecycle import ParserLifecycleWorkflow

LT = "CS_EDR"
NO_LOGS = "No sample logs exist for this log type in the last 30 days."
SNIP = 'filter {\n  mutate {\n    replace => { "f.key" => "k" }\n  }\n}\n'
JS = 'filter {\n  code {\n    "javascript" => `state.set("x", 1)`\n  }\n}\n'


class FakeServer:
    def __init__(self, has_logs: bool = True) -> None:
        self.has_logs = has_logs
        self.exts: Dict[str, Dict[str, Any]] = {}
        self.calls: List[tuple] = []
        self.n = 0
        self.polls_needed = 1
        self.run_results: Optional[List[Dict[str, Any]]] = None
        self.parsers = [{"name": f"p/{LT}/parsers/PB", "type": "PREBUILT", "state": "ACTIVE"}]
        self.fail_get_after_create = False

    # parser bits used by the dry run
    def list_parsers(self, log_type: str = "-", page_size: int = 1000) -> Dict[str, Any]:
        return {"parsers": list(self.parsers)}

    def get_parser(self, log_type: str, parser_id: str) -> Dict[str, Any]:
        self.calls.append(("get_parser", parser_id))
        return {"name": f"p/{LT}/parsers/{parser_id}", "cbn": "QkFTRQ=="}

    def run_parser_batch(self, log_type, parser_cbn_b64, logs, extension_cbn_b64=None):
        self.calls.append(("run", parser_cbn_b64, len(logs), extension_cbn_b64 is not None))
        if self.run_results is not None:
            return {"runParserResults": self.run_results}
        return {"runParserResults": [{"parsedEvents": {"events": [{"event": {"additional": {"k": "v"}}}]}}
                                     for _ in logs]}

    # extensions
    def list_parser_extensions(self, log_type: str = "-", page_size: int = 1000) -> Dict[str, Any]:
        return {"parserExtensions": [dict(x) for x in self.exts.values() if x["state"] != "ARCHIVED"]}

    def get_parser_extension(self, log_type: str, extension_id: str) -> Dict[str, Any]:
        if self.fail_get_after_create:
            raise RuntimeError("boom")
        x = self.exts.get(extension_id)
        if x is None:
            raise ValueError("not found")
        if x["state"] in ("NEW", "VALIDATING"):
            x["_polls"] = x.get("_polls", 0) + 1
            if x["_polls"] > self.polls_needed:
                if x.get("validationSkipped"):
                    x["state"] = "VALIDATION_SKIPPED"
                    x["validationReport"] = f"projects/p/logTypes/{LT}/parserExtensions/{extension_id}/validationReports/r"
                elif self.has_logs:
                    x["state"] = "VALIDATED"
                    x["validationReport"] = f"projects/p/logTypes/{LT}/parserExtensions/{extension_id}/validationReports/r"
                else:
                    x["state"] = "REJECTED"
                    x["validationReport"] = f"projects/p/logTypes/{LT}/parserExtensions/{extension_id}/validationReports/r"
        return {k: v for k, v in x.items() if not k.startswith("_")}

    def get_parser_validation_report(self, name: str) -> Dict[str, Any]:
        xid = name.split("/parserExtensions/")[1].split("/")[0]
        state = self.exts[xid]["state"]
        if state == "REJECTED":
            return {"verdict": "FAIL", "error": {"parsingErrors": [name + "/parsingErrors/0"]}}
        return {"verdict": "SKIPPED" if state == "VALIDATION_SKIPPED" else "PASS"}

    def list_validation_report_errors(self, name: str) -> List[Dict[str, Any]]:
        self.calls.append(("errors", name.rsplit("/", 2)[-2]))
        return [{"name": name + "/x/0", "error": {"code": 2, "message": NO_LOGS}}]

    def create_parser_extension(self, log_type, log_b64, cbn_snippet_b64, validation_skipped=False):
        self.calls.append(("create_ext", base64.b64decode(log_b64).decode(), validation_skipped))
        for xid, x in list(self.exts.items()):  # supersede non-live drafts
            if x["state"] == "REJECTED":
                del self.exts[xid]
            elif x["state"] in ("VALIDATED", "VALIDATION_SKIPPED"):
                x["state"] = "ARCHIVED"
        self.n += 1
        xid = f"x{self.n}"
        self.exts[xid] = {"name": f"p/{LT}/parserExtensions/{xid}", "state": "NEW",
                          "validationSkipped": validation_skipped}
        return {k: v for k, v in self.exts[xid].items()}

    def activate_parser_extension(self, log_type: str, extension_id: str) -> Dict[str, Any]:
        self.calls.append(("activate_ext", extension_id))
        for x in self.exts.values():
            if x["state"] == "LIVE":
                x["state"] = "ARCHIVED"
        self.exts[extension_id]["state"] = "LIVE"
        return {}

    def delete_parser_extension(self, log_type: str, extension_id: str) -> Dict[str, Any]:
        self.calls.append(("delete_ext", extension_id))
        del self.exts[extension_id]
        return {}


def _wf(server: Optional[FakeServer] = None):
    server = server or FakeServer()
    clock = {"t": 0.0}

    def sleep(s: float) -> None:
        clock["t"] += s

    return ParserExtensionLifecycleWorkflow(server, sleep=sleep, clock=lambda: clock["t"]), server


def _writes(server: FakeServer) -> List[tuple]:
    return [c for c in server.calls if c[0] in ("create_ext", "activate_ext", "delete_ext")]


class Helpers(unittest.TestCase):
    def test_code_filter_detection(self) -> None:
        self.assertTrue(uses_code_filter(JS))
        self.assertFalse(uses_code_filter(SNIP))
        self.assertFalse(uses_code_filter('filter {\n  # code { was here\n  mutate { }\n}'))
        self.assertFalse(uses_code_filter('filter { mutate { replace => { "zip_code" => "x" } } }'))

    def test_extension_id(self) -> None:
        self.assertEqual(normalize_extension_id(f"projects/p/logTypes/{LT}/parserExtensions/abc"), "abc")
        for bad in ("", "a/b", "a b", None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                normalize_extension_id(bad)  # type: ignore[arg-type]


class Create(unittest.TestCase):
    def test_refuses_js_and_missing_inputs_before_any_call(self) -> None:
        wf, server = _wf()
        with self.assertRaisesRegex(ValueError, "'code' filter"):
            wf.create(LT, JS, "log")
        for snippet, sample in (("", "log"), (SNIP, ""), (SNIP, "   ")):
            with self.subTest(snippet=snippet, sample=sample), self.assertRaises(ValueError):
                wf.create(LT, snippet, sample)
        with self.assertRaises(ValueError):
            wf.create(LT, SNIP, "log", extra_sample_logs=["x"] * 50)
        self.assertEqual(server.calls, [])

    def test_dry_run_then_create_and_validate(self) -> None:
        wf, server = _wf()
        r = wf.create(LT, SNIP, "raw log 1", extra_sample_logs=["raw log 2"])
        self.assertIsInstance(r, ParserExtensionWriteResult)
        self.assertEqual((r.state, r.validation_verdict, r.validation_errors), ("VALIDATED", "PASS", []))
        self.assertEqual([d["ok"] for d in r.dry_run_results], [True, True])
        self.assertIn(("run", "QkFTRQ==", 2, True), server.calls)
        self.assertIn(("create_ext", "raw log 1", False), server.calls)

    def test_dry_run_failure_aborts_unless_forced(self) -> None:
        server = FakeServer()
        server.run_results = [{"error": "bad"}]  # second sample gets no result -> also a failure
        wf, _ = _wf(server)
        with self.assertRaisesRegex(ValueError, "2 of 2"):
            wf.create(LT, SNIP, "a", extra_sample_logs=["b"])
        self.assertEqual(_writes(server), [])
        r = wf.create(LT, SNIP, "a", extra_sample_logs=["b"], force=True)
        self.assertTrue(any("force=True" in w for w in r.warnings))

    def test_no_listed_parser_needs_parser_id_or_force(self) -> None:
        server = FakeServer()
        server.parsers = []
        wf, _ = _wf(server)
        with self.assertRaisesRegex(ValueError, "dry_run_parser_id"):
            wf.create(LT, SNIP, "a")
        r = wf.create(LT, SNIP, "a", dry_run_parser_id="123")
        self.assertIn(("get_parser", "123"), server.calls)
        self.assertEqual(r.state, "VALIDATED")
        self.assertEqual(wf.create(LT, SNIP, "a", dry_run=False).dry_run_results, [])

    def test_rejected_reports_server_message_and_hint(self) -> None:
        wf, _ = _wf(FakeServer(has_logs=False))
        r = wf.create(LT, SNIP, "a")
        self.assertEqual((r.state, r.validation_verdict, r.validation_errors), ("REJECTED", "FAIL", [NO_LOGS]))
        self.assertTrue(any("validation_skipped=True" in w for w in r.warnings))

    def test_validation_skipped(self) -> None:
        wf, server = _wf(FakeServer(has_logs=False))
        r = wf.create(LT, SNIP, "a", validation_skipped=True)
        self.assertEqual((r.state, r.validation_skipped, r.validation_verdict), ("VALIDATION_SKIPPED", True, "SKIPPED"))
        self.assertIn(("create_ext", "a", True), server.calls)
        self.assertTrue(any("skipped" in w for w in r.warnings))

    def test_warns_about_live_and_draft_extensions(self) -> None:
        wf, server = _wf()
        live = wf.create(LT, SNIP, "a").extension_id
        wf.activate(LT, live)
        draft = wf.create(LT, SNIP, "b").extension_id
        r = wf.create(LT, SNIP, "c")
        self.assertEqual(r.live_extension_ids, [live])
        self.assertTrue(any(f"archive the LIVE extension {live}" in w for w in r.warnings))
        self.assertTrue(any(f"supersedes the non-live draft extension {draft}" in w for w in r.warnings))

    def test_timeout_and_no_wait(self) -> None:
        wf, server = _wf()
        self.assertEqual(wf.create(LT, SNIP, "a", wait_for_validation=False).state, "NEW")
        server.polls_needed = 10**6
        r = wf.create(LT, SNIP, "a", timeout_s=6)
        self.assertTrue(any("still" in w for w in r.warnings))

    def test_created_id_is_kept_when_status_read_fails(self) -> None:
        server = FakeServer()
        wf, _ = _wf(server)
        server.fail_get_after_create = True
        with self.assertRaisesRegex(RuntimeError, "Parser extension x1 was created"):
            wf.create(LT, SNIP, "a")


class Activate(unittest.TestCase):
    def test_activate_archives_previous_live(self) -> None:
        wf, server = _wf()
        a = wf.create(LT, SNIP, "a").extension_id
        self.assertEqual(wf.activate(LT, a).state, "LIVE")
        server.exts["x0"] = {"name": f"p/{LT}/parserExtensions/x0", "state": "LIVE"}  # pretend another is LIVE
        server.exts[a]["state"] = "VALIDATED"
        r = wf.activate(LT, a)
        self.assertEqual((r.state, r.live_extension_ids, r.archived_extension_ids), ("LIVE", ["x0"], ["x0"]))

    def test_refusals(self) -> None:
        wf, server = _wf(FakeServer(has_logs=False))
        rejected = wf.create(LT, SNIP, "a").extension_id
        with self.assertRaisesRegex(ValueError, "REJECTED.*No sample logs"):
            wf.activate(LT, rejected)
        self.assertNotIn(("activate_ext", rejected), server.calls)
        r = wf.activate(LT, rejected, force=True)
        self.assertTrue(any("Forced" in w for w in r.warnings))
        server.exts["old"] = {"name": f"p/{LT}/parserExtensions/old", "state": "ARCHIVED"}
        with self.assertRaisesRegex(ValueError, "ARCHIVED"):
            wf.activate(LT, "old", force=True)

    def test_already_live_and_pending_timeout(self) -> None:
        wf, server = _wf()
        server.exts["L"] = {"name": f"p/{LT}/parserExtensions/L", "state": "LIVE"}
        self.assertTrue(any("already LIVE" in w for w in wf.activate(LT, "L").warnings))
        pid = wf.create(LT, SNIP, "a", wait_for_validation=False).extension_id
        server.polls_needed = 10**6
        with self.assertRaisesRegex(ValueError, "NEW|VALIDATING"):
            wf.activate(LT, pid, timeout_s=3)


class Delete(unittest.TestCase):
    def test_delete_live_warns(self) -> None:
        wf, server = _wf()
        x = wf.create(LT, SNIP, "a").extension_id
        wf.activate(LT, x)
        r = wf.delete(LT, x)
        self.assertEqual((r.state, server.calls[-1]), (None, ("delete_ext", x)))
        self.assertTrue(any("no live extension" in w for w in r.warnings))


class ParserCreateValidationSkipped(unittest.TestCase):
    def test_flag_is_sent_and_warned(self) -> None:
        adapter = MagicMock()
        adapter.create_parser.return_value = {"name": "p/parsers/9", "state": "INACTIVE", "validationStage": "NEW"}
        adapter.get_parser.return_value = {"name": "p/parsers/9", "state": "INACTIVE", "validationStage": "VALIDATION_SKIPPED",
                                           "validationReport": "projects/p/logTypes/X/parsers/9/validationReports/r"}
        adapter.get_parser_validation_report.return_value = {"verdict": "SKIPPED"}
        r = ParserLifecycleWorkflow(adapter, sleep=lambda s: None).create("CUSTOM_CSV_LOG", "filter {}", validation_skipped=True)
        self.assertTrue(adapter.create_parser.call_args.kwargs["validation_skipped"])
        self.assertEqual((r.validation_stage, r.validation_verdict), ("VALIDATION_SKIPPED", "SKIPPED"))
        self.assertTrue(any("skipped" in w for w in r.warnings))

    def test_parser_id_kept_when_validation_read_fails(self) -> None:
        adapter = MagicMock()
        adapter.create_parser.return_value = {"name": "p/parsers/9"}
        adapter.get_parser.side_effect = RuntimeError("boom")
        with self.assertRaisesRegex(RuntimeError, "Parser 9 was created"):
            ParserLifecycleWorkflow(adapter, sleep=lambda s: None).create("CUSTOM_CSV_LOG", "filter {}")


class AdapterRequests(unittest.TestCase):
    def _ad(self) -> GoogleSecOpsAdapter:
        ad = GoogleSecOpsAdapter.__new__(GoogleSecOpsAdapter)
        ad.project_number, ad.location, ad.customer_id = "123", "us", "cust"
        ad._request = MagicMock(return_value={"name": "x", "parsingErrors": [{"error": {"message": "m"}}],
                                              "validationErrors": [{"error": {"message": "v"}}]})
        return ad

    def test_paths_and_bodies(self) -> None:
        ad = self._ad()
        base = "/v1alpha/projects/123/locations/us/instances/cust/logTypes/CS_EDR"
        ad.create_parser_extension(LT, "bG9n", "c25pcA==")
        self.assertEqual(ad._request.call_args.args, ("POST", f"{base}/parserExtensions"))
        self.assertEqual(ad._request.call_args.kwargs["body"], {"log": "bG9n", "cbn_snippet": "c25pcA=="})
        ad.create_parser_extension(LT, "bG9n", "c25pcA==", validation_skipped=True)
        self.assertTrue(ad._request.call_args.kwargs["body"]["validation_skipped"])
        ad.activate_parser_extension(LT, "e1")
        self.assertEqual(ad._request.call_args.args, ("POST", f"{base}/parserExtensions/e1:activate"))
        ad.delete_parser_extension(LT, "e1")
        self.assertEqual(ad._request.call_args.args, ("DELETE", f"{base}/parserExtensions/e1"))
        ad.run_parser_batch(LT, "QkFTRQ==", ["l1", "l2"], extension_cbn_b64="c25pcA==")
        body = ad._request.call_args.kwargs["body"]
        self.assertEqual((ad._request.call_args.args[1], body["parser_extension"], len(body["log"])),
                         (f"{base}:runParser", {"cbn_snippet": "c25pcA=="}, 2))
        ad.create_parser(LT, "Zm9v", validation_skipped=True)
        self.assertTrue(ad._request.call_args.kwargs["body"]["validation_skipped"])

    def test_report_error_collections_and_guards(self) -> None:
        ad = self._ad()
        rep = "projects/p/logTypes/X/parserExtensions/e/validationReports/r"
        self.assertEqual(ad.list_validation_report_errors(rep), [{"error": {"message": "m"}}])
        self.assertEqual(ad._request.call_args.args, ("GET", f"/v1alpha/{rep}/parsingErrors"))
        erep = "projects/p/logTypes/X/parserExtensions/e/extensionValidationReports/e"
        self.assertEqual(ad.list_validation_report_errors(erep), [{"error": {"message": "v"}}])
        self.assertEqual(ad._request.call_args.args, ("GET", f"/v1alpha/{erep}/validationErrors"))
        ad.get_parser_validation_report(rep)  # extension report names are accepted
        for bad in ("projects/p/x", "projects/p/parserExtensions/e/validationReports/../x", "http://x"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ad.list_validation_report_errors(bad)


def _engine():
    from secops_engine_sdk import SecOpsEngine
    from secops_engine_sdk.engine.registry import WorkflowRegistry

    return SecOpsEngine(adapter=object(), custom_registry=WorkflowRegistry())


class Capabilities(unittest.TestCase):
    IDS = {"parser.extensions.create": "create_parser_extension",
           "parser.extensions.activate": "activate_parser_extension",
           "parser.extensions.delete": "delete_parser_extension"}

    def test_metadata_and_agent_exclusion(self) -> None:
        engine = _engine()
        for cap_id, mcp in self.IDS.items():
            cap = engine.registry.get(cap_id)
            with self.subTest(cap_id=cap_id):
                self.assertEqual((cap.kind, cap.mcp_tool_name), ("primitive", mcp))
                self.assertTrue(cap.side_effects)
        from secops_engine_sdk.engine.agent_tools import build_registry_toolset

        names = {getattr(t, "__name__", "") for t in build_registry_toolset(engine)}
        self.assertFalse(names & set(self.IDS.values()))

    def test_facade_forwards(self) -> None:
        engine = _engine()
        rec = MagicMock()
        engine._wf_cache["_parser_extension_lifecycle_wf"] = rec
        engine.create_parser_extension(LT, SNIP, "log", validation_skipped=True, dry_run_parser_id="7")
        kw = rec.create.call_args.kwargs
        self.assertEqual((kw["validation_skipped"], kw["dry_run_parser_id"], kw["sample_log"]), (True, "7", "log"))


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

    def test_extension_create_reads_files(self) -> None:
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            sp, lp = os.path.join(d, "s.conf"), os.path.join(d, "l.txt")
            open(sp, "w").write(SNIP)
            open(lp, "w").write("raw log\n")
            res = ParserExtensionWriteResult(action="create", log_type=LT, extension_id="e1", state="VALIDATED",
                                             validation_verdict="PASS", dry_run_results=[{"ok": True, "events": 1}])
            text, call = self._run(["parser", "extension-create", LT, "--snippet-file", sp, "--log-file", lp,
                                    "--skip-validation"], "create_parser_extension", res)
        self.assertEqual(call.args, (LT, SNIP, "raw log"))
        self.assertTrue(call.kwargs["validation_skipped"])
        for expected in ("[CREATE]", "VALIDATED", "Verdict    : PASS", "Dry run    : ok"):
            self.assertIn(expected, text)

    def test_activate_json_and_refusal(self) -> None:
        res = ParserExtensionWriteResult(action="activate", log_type=LT, extension_id="e2", state="LIVE",
                                         archived_extension_ids=["e1"])
        text, call = self._run(["parser", "extension-activate", LT, "e2", "--json"], "activate_parser_extension", res)
        self.assertEqual(call.kwargs, {"force": False})
        self.assertEqual(json.loads(text)["archived_extension_ids"], ["e1"])
        with self.assertRaises(SystemExit) as ctx:
            self._run(["parser", "extension-delete", LT, "e2"], "delete_parser_extension", error=ValueError("x"))
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
