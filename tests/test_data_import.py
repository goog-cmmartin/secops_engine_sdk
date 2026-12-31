"""Data import (log.import, event.import_udm) and read-only forwarders (forwarder.list/get):
checks before any write, forwarder resolution without creation, request shapes (base64,
timestamps, labels, namespace, chunking), verification polling, capability metadata and CLI.
Shapes follow the official REST reference and were verified live 2026-12-31."""

import argparse
import base64
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace
from typing import Any, List
from unittest.mock import MagicMock, patch

from secops_engine_sdk.adapters import GoogleSecOpsAdapter
from secops_engine_sdk.engine.domain import DataImportResult, ForwarderSummary
from secops_engine_sdk.engine.workflows import data_import
from secops_engine_sdk.engine.workflows.data_import import DataImportWorkflow, ForwarderWorkflow

INST = "projects/123/locations/us/instances/cust"
FWD = {"name": f"{INST}/forwarders/cc7e", "displayName": "Wrapper-SDK-Forwarder", "state": "ACTIVE"}


class FakeAdapter:
    def __init__(self) -> None:
        self.calls: List[tuple] = []

    def list_forwarders(self, page_size=1000, page_token=None):
        self.calls.append(("forwarders", page_token))
        return {"forwarders": [FWD], "nextPageToken": "p2"} if page_token is None else \
            {"forwarders": [{"name": f"{INST}/forwarders/6a2a", "displayName": "DemoverseForwarder"}]}

    def get_forwarder(self, fid):
        return FWD

    def list_log_types(self, page_size=1000, page_token=None):
        return {"logTypes": [{"name": f"{INST}/logTypes/BRO_JSON"}, {"name": f"{INST}/logTypes/OKTA"}]}

    def import_logs(self, log_type, logs, forwarder=None, source_filename=None):
        self.calls.append(("import_logs", log_type, logs, forwarder, source_filename))
        return {}

    def import_udm_events(self, events):
        self.calls.append(("import_udm", events))
        return {}


def _imports(ad: FakeAdapter, kind: str = "import_logs") -> List[tuple]:
    return [c for c in ad.calls if c[0] == kind]


class Clock:
    def __init__(self) -> None:
        self.t = 0.0

    def now(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.t += s


class Forwarders(unittest.TestCase):
    def test_list_pages_and_resolve(self) -> None:
        wf = ForwarderWorkflow(FakeAdapter())
        self.assertEqual([f.forwarder_id for f in wf.list()], ["cc7e", "6a2a"])
        for ref in ("cc7e", f"{INST}/forwarders/cc7e", "wrapper-sdk-forwarder"):
            self.assertEqual(wf.resolve(ref).forwarder_id, "cc7e")
        with self.assertRaises(ValueError) as ctx:
            wf.resolve("Missing")
        self.assertIn("never creates forwarders", str(ctx.exception))
        self.assertIn("DemoverseForwarder (6a2a)", str(ctx.exception))
        self.assertIsInstance(wf.get("cc7e"), ForwarderSummary)


class ImportLogs(unittest.TestCase):
    def test_request_shape_with_forwarder_labels_namespace(self) -> None:
        ad = FakeAdapter()
        res = DataImportWorkflow(ad).import_logs("bro_json", ['{"a": 1}', '{"a": 2}'], forwarder="Wrapper-SDK-Forwarder",
                                                 namespace="lab", labels={"source": "sdk"},
                                                 log_entry_time="2026-12-31T10:00:00Z", confirm=True)
        (_, log_type, logs, forwarder, _src), = _imports(ad)
        self.assertEqual((log_type, forwarder), ("BRO_JSON", f"{INST}/forwarders/cc7e"))
        self.assertEqual(base64.b64decode(logs[0]["data"]).decode(), '{"a": 1}')
        self.assertEqual(logs[0]["logEntryTime"], "2026-12-31T10:00:00.000000Z")
        self.assertGreaterEqual(logs[0]["collectionTime"], logs[0]["logEntryTime"])
        self.assertEqual((logs[0]["environmentNamespace"], logs[0]["labels"]), ("lab", {"source": {"value": "sdk"}}))
        self.assertIsInstance(res, DataImportResult)
        self.assertEqual((res.kind, res.count, res.batches, res.warnings), ("logs", 2, 1, []))

    def test_without_forwarder_warns_and_sends_none(self) -> None:
        ad = FakeAdapter()
        res = DataImportWorkflow(ad).import_logs("OKTA", "single entry, not split\nsecond line", confirm=True)
        (_, _, logs, forwarder, _),  = _imports(ad)
        self.assertEqual((len(logs), forwarder), (1, None))
        self.assertIn("default API collector", res.warnings[0])

    def test_checks_before_any_write(self) -> None:
        cases = [
            (dict(log_type="BRO_JSON", logs=[]), "non-empty strings"),
            (dict(log_type="BRO_JSON", logs=["ok", "  "]), "non-empty strings"),
            (dict(log_type="", logs=["x"]), "log_type is required"),
            (dict(log_type="BRO_JSON", logs=["x"], confirm=False), "confirm=True"),
            (dict(log_type="NOT_A_TYPE", logs=["x"]), "Unknown log type"),
            (dict(log_type="BRO_JSON", logs=["x"], forwarder="nope"), "not found"),
            (dict(log_type="BRO_JSON", logs=["x"], log_entry_time="2026-12-31T10:00:00Z",
                  collection_time="2026-12-31T09:00:00Z"), "collection_time"),
            (dict(log_type="BRO_JSON", logs=["has m", "lacks"], verify_marker="m"), "verify_marker"),
        ]
        for kwargs, text in cases:
            ad = FakeAdapter()
            kwargs = {"confirm": True, **kwargs}
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError) as ctx:
                    DataImportWorkflow(ad).import_logs(**kwargs)
                self.assertIn(text, str(ctx.exception))
                self.assertEqual(_imports(ad), [])

    def test_chunking(self) -> None:
        ad = FakeAdapter()
        with patch.object(data_import, "MAX_LOGS_PER_REQUEST", 2):
            res = DataImportWorkflow(ad).import_logs("BRO_JSON", [f"l{i}" for i in range(5)], confirm=True)
        self.assertEqual([len(c[2]) for c in _imports(ad)], [2, 2, 1])
        self.assertEqual(res.batches, 3)
        ad = FakeAdapter()
        with patch.object(data_import, "MAX_BYTES_PER_REQUEST", 500):
            DataImportWorkflow(ad).import_logs("BRO_JSON", ["x" * 200] * 3, confirm=True)
        self.assertEqual([len(c[2]) for c in _imports(ad)], [1, 1, 1])

    def test_verify_polls_raw_search(self) -> None:
        counts = iter([0, 1, 2])
        search = MagicMock(side_effect=lambda *a, **k: SimpleNamespace(matches=[None] * next(counts)))
        clock = Clock()
        wf = DataImportWorkflow(FakeAdapter(), raw_search=search, sleep=clock.sleep, clock=clock.now)
        res = wf.import_logs("BRO_JSON", ["a mk", "b mk"], confirm=True, verify_marker="mk", poll_s=30)
        self.assertEqual((res.verified, res.found, res.verify_seconds), (True, 2, 60.0))
        self.assertEqual(search.call_args.args, ('raw = "mk"',))
        self.assertEqual(search.call_args.kwargs, {"lookback_hours": 24, "log_types": ["BRO_JSON"]})

    def test_verify_timeout(self) -> None:
        clock = Clock()
        wf = DataImportWorkflow(FakeAdapter(), raw_search=lambda *a, **k: SimpleNamespace(matches=[]),
                                sleep=clock.sleep, clock=clock.now)
        res = wf.import_logs("BRO_JSON", ["mk"], confirm=True, verify_marker="mk", verify_timeout_s=60, poll_s=30)
        self.assertEqual((res.verified, res.found), (False, 0))
        self.assertIn("Found 0 of 1", res.warnings[-1])


class ImportUdm(unittest.TestCase):
    EV = {"metadata": {"eventTimestamp": "2026-12-31T10:00:00Z", "eventType": "GENERIC_EVENT", "description": "mk"}}

    def test_shape_and_chunking(self) -> None:
        ad = FakeAdapter()
        with patch.object(data_import, "MAX_LOGS_PER_REQUEST", 2):
            res = DataImportWorkflow(ad).import_udm([self.EV] * 3, confirm=True)
        self.assertEqual([len(c[1]) for c in _imports(ad, "import_udm")], [2, 1])
        self.assertEqual((res.kind, res.count, res.batches), ("udm", 3, 2))

    def test_checks(self) -> None:
        for events, text in (([], "at least one"), ([{"x": 1}], "metadata object"),
                             ([{"metadata": {"eventType": "GENERIC_EVENT"}}], "eventTimestamp"),
                             ([{"metadata": {"eventTimestamp": "t"}}], "eventType")):
            ad = FakeAdapter()
            with self.subTest(text=text):
                with self.assertRaises(ValueError) as ctx:
                    DataImportWorkflow(ad).import_udm(events, confirm=True)
                self.assertIn(text, str(ctx.exception))
                self.assertEqual(_imports(ad, "import_udm"), [])
        with self.assertRaises(ValueError):
            DataImportWorkflow(FakeAdapter()).import_udm([self.EV])

    def test_verify_query_and_query_error(self) -> None:
        clock = Clock()
        search = MagicMock(return_value=SimpleNamespace(events=[{}], error=None))
        res = DataImportWorkflow(FakeAdapter(), udm_search=search, sleep=clock.sleep, clock=clock.now).import_udm(
            [self.EV], confirm=True, verify_query='metadata.description = "mk"')
        self.assertEqual((res.verified, search.call_args.args), (True, ('metadata.description = "mk"',)))
        bad = MagicMock(return_value=SimpleNamespace(events=[], error="syntax"))
        with self.assertRaises(ValueError):
            DataImportWorkflow(FakeAdapter(), udm_search=bad).import_udm([self.EV], confirm=True, verify_query="x")


class AdapterRequests(unittest.TestCase):
    def test_paths_and_bodies(self) -> None:
        ad = GoogleSecOpsAdapter.__new__(GoogleSecOpsAdapter)
        ad.project_number, ad.location, ad.customer_id = "123", "us", "cust"
        ad._request = MagicMock(return_value={})
        base = f"/v1alpha/{INST}"
        ad.import_logs("BRO_JSON", [{"data": "eA=="}], forwarder=FWD["name"], source_filename="f.log")
        self.assertEqual((ad._request.call_args.args, ad._request.call_args.kwargs["body"]),
                         (("POST", f"{base}/logTypes/BRO_JSON/logs:import"),
                          {"inlineSource": {"logs": [{"data": "eA=="}], "forwarder": FWD["name"], "sourceFilename": "f.log"}}))
        ad.import_logs("OKTA", [{"data": "eA=="}])
        self.assertEqual(ad._request.call_args.kwargs["body"], {"inlineSource": {"logs": [{"data": "eA=="}]}})
        ad.import_udm_events([{"metadata": {}}])
        self.assertEqual((ad._request.call_args.args, ad._request.call_args.kwargs["body"]),
                         (("POST", f"{base}/events:import"), {"inlineSource": {"events": [{"udm": {"metadata": {}}}]}}))
        ad._request = MagicMock(return_value={"forwarders": []})
        ad.list_forwarders()
        self.assertEqual(ad._request.call_args.args, ("GET", f"{base}/forwarders"))
        for call in (lambda: ad.import_logs("BRO_JSON", []), lambda: ad.import_udm_events([])):
            with self.assertRaises(ValueError):
                call()


def _engine():
    from secops_engine_sdk import SecOpsEngine
    from secops_engine_sdk.engine.registry import WorkflowRegistry

    return SecOpsEngine(adapter=object(), custom_registry=WorkflowRegistry())


class Capabilities(unittest.TestCase):
    def test_metadata_and_agent_exposure(self) -> None:
        engine = _engine()
        for cap_id, mcp in (("log.import", "import_logs"), ("event.import_udm", "import_udm_events")):
            cap = engine.registry.get(cap_id)
            with self.subTest(cap_id=cap_id):
                self.assertEqual((cap.kind, cap.mcp_tool_name), ("primitive", mcp))
                self.assertTrue(cap.side_effects)
        self.assertEqual(engine.registry.get("forwarder.list").side_effects, [])
        from secops_engine_sdk.engine.agent_tools import build_registry_toolset

        names = {getattr(t, "__name__", "") for t in build_registry_toolset(engine)}
        self.assertFalse(names & {"import_logs", "import_udm_events"})
        self.assertIn("list_forwarders", names)

    def test_facade_forwards(self) -> None:
        engine = _engine()
        rec = MagicMock()
        engine._wf_cache["_data_import_wf"] = rec
        engine.import_logs("BRO_JSON", ["x"], confirm=True, verify_marker="x")
        self.assertEqual(rec.import_logs.call_args.kwargs["verify_marker"], "x")
        engine.import_udm_events([{}], confirm=True)
        self.assertEqual(rec.import_udm.call_args.kwargs, {"events": [{}], "confirm": True, "verify_query": None,
                                                           "verify_timeout_s": 600.0})


class Cli(unittest.TestCase):
    def _run(self, argv: List[str], method: str, result: Any):
        from secops_engine_sdk.clients.cli.commands import ingestion as cli

        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="command")
        cli.add_import_parser(sub)
        cli.add_forwarder_parser(sub)
        args = parser.parse_args(argv)
        engine = MagicMock()
        getattr(engine, method).return_value = result
        out, err = io.StringIO(), io.StringIO()
        runner = cli.run_import_cli if argv[0] == "import" else cli.run_forwarder_cli
        with patch.object(cli, "make_engine", return_value=engine), redirect_stdout(out), redirect_stderr(err):
            runner(args)
        return out.getvalue(), err.getvalue(), getattr(engine, method)

    def test_import_logs_from_file(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "x.log")
            with open(path, "w") as fh:
                fh.write("line one mk\n\nline two mk\n")
            res = DataImportResult(kind="logs", count=2, batches=1, log_type="BRO_JSON", verified=True, found=2,
                                   verify_seconds=31.0)
            text, _, m = self._run(["import", "logs", "BRO_JSON", path, "--label", "src=sdk", "--verify-marker", "mk",
                                    "--yes"], "import_logs", res)
        self.assertEqual(m.call_args.args, ("BRO_JSON", ["line one mk", "line two mk"]))
        self.assertEqual((m.call_args.kwargs["labels"], m.call_args.kwargs["confirm"]), ({"src": "sdk"}, True))
        self.assertIn("Imported 2 log entries as BRO_JSON", text)
        self.assertIn("Verified: True (2 found in 31.0s)", text)

    def test_import_udm_and_failed_verify_exit(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "e.json")
            with open(path, "w") as fh:
                json.dump({"metadata": {}}, fh)
            res = DataImportResult(kind="udm", count=1, batches=1, verified=False, found=0, verify_seconds=600.0,
                                   warnings=["Found 0 of 1"])
            with self.assertRaises(SystemExit) as ctx:
                self._run(["import", "udm", path, "--verify-query", "q", "--yes"], "import_udm_events", res)
        self.assertEqual(ctx.exception.code, 1)

    def test_forwarder_list(self) -> None:
        text, _, _ = self._run(["forwarder", "list"], "list_forwarders",
                               [ForwarderSummary(forwarder_id="cc7e", name="n", display_name="Wrapper-SDK-Forwarder")])
        self.assertIn("cc7e | Wrapper-SDK-Forwarder", text)
        self.assertIn("end of life", text)


if __name__ == "__main__":
    unittest.main()
