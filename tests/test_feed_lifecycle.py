"""Feed lifecycle writes (feed.create/update/delete/enable/disable/generate_secret): schema-driven
settings key and required fields, redaction, update masks (incl. details logType carry-over),
confirmations, idempotent state changes, secret handling, adapter shapes, capability metadata
and CLI verbs. The fake server models behaviour verified live 2026-12-31."""

import argparse
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

from secops_engine_sdk.adapters import GoogleSecOpsAdapter
from secops_engine_sdk.engine.domain import FeedWriteResult
from secops_engine_sdk.engine.workflows.feed_lifecycle import FeedLifecycleWorkflow, normalize_feed_id, redact

INST = "projects/123/locations/us/instances/cust"
S3_SCHEMA = {"logType": "AWS_CLOUDTRAIL", "detailsFieldSchemas": [
    {"fieldPath": "details.amazon_s3_v2_settings.s3_uri", "displayName": "S3 URI", "required": True, "type": "STRING"},
    {"fieldPath": "details.amazon_s3_v2_settings.source_deletion_option", "displayName": "Source Deletion Option",
     "required": True, "type": "ENUM"},
    {"fieldPath": "details.amazon_s3_v2_settings.authentication.secret_access_key", "displayName": "Secret",
     "type": "STRING_SECRET"},
]}
GCS_SCHEMA = {"logType": "OKTA", "detailsFieldSchemas": [
    {"fieldPath": "details.gcs_v2_settings.bucket_uri", "displayName": "Storage bucket URI", "required": True}]}
WEBHOOK_SCHEMA = {"logType": "CUSTOM_CSV_LOG", "detailsFieldSchemas": [
    {"fieldPath": "details.https_push_webhook_settings.split_delimiter", "displayName": "Split delimiter"}]}


class FakeAdapter:
    project_number, location, customer_id = "123", "us", "cust"

    def __init__(self) -> None:
        self.feeds: Dict[str, Dict[str, Any]] = {}
        self.calls: List[tuple] = []
        self.schemas = {"AMAZON_S3_V2": [S3_SCHEMA], "GOOGLE_CLOUD_STORAGE_V2": [GCS_SCHEMA],
                        "HTTPS_PUSH_WEBHOOK": [WEBHOOK_SCHEMA]}
        self.n = 0

    def list_feed_log_type_schemas(self, src, page_size=1000, page_token=None, omit_details_fields=True):
        self.calls.append(("schemas", src, page_token))
        items = self.schemas.get(src, [])
        if page_token is None and len(items) > 1:
            return {"logTypeSchemas": items[:1], "nextPageToken": "p2"}
        return {"logTypeSchemas": items[1:] if page_token else items}

    def create_feed(self, feed):
        self.calls.append(("create", feed))
        self.n += 1
        fid = f"f{self.n}"
        self.feeds[fid] = {"name": f"{INST}/feeds/{fid}", "state": "ACTIVE", **feed}
        return dict(self.feeds[fid])

    def get_feed(self, fid):
        if fid not in self.feeds:
            raise ValueError("404")
        return json.loads(json.dumps(self.feeds[fid]))

    def update_feed(self, fid, feed, mask):
        self.calls.append(("update", fid, feed, mask))
        if "details" in feed and not feed["details"].get("logType"):
            raise RuntimeError("400 malformed resource name")
        f = self.feeds[fid]
        if "displayName" in feed:
            f["displayName"] = feed["displayName"]
        for k, v in feed.get("details", {}).items():
            f.setdefault("details", {})[k] = v
        return dict(f)

    def delete_feed(self, fid):
        self.calls.append(("delete", fid))
        del self.feeds[fid]
        return {}

    def enable_feed(self, fid):
        self.calls.append(("enable", fid))
        self.feeds[fid]["state"] = "ACTIVE"
        return dict(self.feeds[fid])

    def disable_feed(self, fid):
        self.calls.append(("disable", fid))
        self.feeds[fid]["state"] = "INACTIVE"
        return dict(self.feeds[fid])

    def generate_feed_secret(self, fid):
        self.calls.append(("secret", fid))
        return {"secret": "s" * 64}


def _wf():
    ad = FakeAdapter()
    return FeedLifecycleWorkflow(ad), ad


def _writes(ad: FakeAdapter) -> List[tuple]:
    return [c for c in ad.calls if c[0] in ("create", "update", "delete", "enable", "disable", "secret")]


class Helpers(unittest.TestCase):
    def test_feed_id(self) -> None:
        self.assertEqual(normalize_feed_id(f"{INST}/feeds/abc"), "abc")
        for bad in ("", "a/b", " a b", None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                normalize_feed_id(bad)  # type: ignore[arg-type]

    def test_redaction(self) -> None:
        obj = {"details": {"amazonS3V2Settings": {"s3Uri": "s3://b", "authentication": {
            "secretAccessKey": "AKIA..", "accessKeyId": "id", "region": "x"}}, "apiKey": "k", "token": ""}}
        out = redact(obj, {"details.amazon_s3_v2_settings.authentication.region"})
        auth = out["details"]["amazonS3V2Settings"]["authentication"]
        self.assertEqual((auth["secretAccessKey"], auth["accessKeyId"], auth["region"]), ("[REDACTED]", "[REDACTED]", "[REDACTED]"))
        self.assertEqual((out["details"]["apiKey"], out["details"]["token"]), ("[REDACTED]", ""))
        self.assertEqual(out["details"]["amazonS3V2Settings"]["s3Uri"], "s3://b")
        self.assertEqual(obj["details"]["apiKey"], "k")  # original untouched


class Create(unittest.TestCase):
    def test_settings_key_from_schema_and_body(self) -> None:
        wf, ad = _wf()
        r = wf.create("GCS", "okta", "google_cloud_storage_v2", settings={"bucketUri": "gs://b"},
                      namespace="ns", labels={"a": 1})
        body = ad.calls[-1][1]
        self.assertEqual(body["details"]["gcsV2Settings"], {"bucketUri": "gs://b"})  # not googleCloudStorageV2Settings
        self.assertEqual((body["details"]["logType"], body["details"]["feedSourceType"]),
                         (f"{INST}/logTypes/OKTA", "GOOGLE_CLOUD_STORAGE_V2"))
        self.assertEqual((body["details"]["assetNamespace"], body["details"]["labels"]), ("ns", {"a": "1"}))
        self.assertIsInstance(r, FeedWriteResult)
        self.assertEqual((r.action, r.state, r.log_type, r.feed_source_type), ("create", "ACTIVE", "OKTA", "GOOGLE_CLOUD_STORAGE_V2"))
        self.assertTrue(any("ACTIVE immediately" in w for w in r.warnings))

    def test_required_fields_and_secret_redaction(self) -> None:
        wf, ad = _wf()
        with self.assertRaisesRegex(ValueError, "S3 URI, Source Deletion Option"):
            wf.create("S3", "AWS_CLOUDTRAIL", "AMAZON_S3_V2", settings={})
        r = wf.create("S3", "AWS_CLOUDTRAIL", "AMAZON_S3_V2", settings={
            "s3_uri": "s3://b", "sourceDeletionOption": "NEVER", "authentication": {"secret_access_key": "SECRET"}})
        self.assertEqual(r.feed["details"]["amazonS3V2Settings"]["authentication"]["secret_access_key"], "[REDACTED]")
        self.assertEqual(ad.calls[-1][1]["details"]["amazonS3V2Settings"]["authentication"]["secret_access_key"], "SECRET")

    def test_schema_paging_cache_and_unsupported_pair(self) -> None:
        wf, ad = _wf()
        ad.schemas["AMAZON_S3_V2"] = [{"logType": "OTHER"}, S3_SCHEMA]
        self.assertEqual(wf.log_type_schema("AMAZON_S3_V2", "AWS_CLOUDTRAIL"), S3_SCHEMA)
        n = len(ad.calls)
        wf.log_type_schema("AMAZON_S3_V2", "AWS_CLOUDTRAIL")
        self.assertEqual(len(ad.calls), n)  # cached
        with self.assertRaisesRegex(ValueError, "No feed schema"):
            wf.create("x", "NOPE", "AMAZON_S3_V2", settings={})
        self.assertEqual(_writes(ad), [])

    def test_raw_details_escape_hatch_and_input_checks(self) -> None:
        wf, ad = _wf()
        r = wf.create("API", "CS_DETECTS", "API", details={"crowdstrikeAlertsSettings": {"x": 1}})
        body = ad.calls[-1][1]["details"]
        self.assertEqual((body["crowdstrikeAlertsSettings"], body["feedSourceType"], body["logType"]),
                         ({"x": 1}, "API", f"{INST}/logTypes/CS_DETECTS"))
        self.assertTrue(any("without schema checks" in w for w in r.warnings))
        for kwargs in ({"display_name": ""}, {"log_type": "bad type"}, {"source_type": "bad-type"},
                       {"settings": "x"}, {"labels": ["a"]}):
            args = {"display_name": "n", "log_type": "CUSTOM_CSV_LOG", "source_type": "HTTPS_PUSH_WEBHOOK", **kwargs}
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                wf.create(**args)

    def test_push_feed_hint(self) -> None:
        wf, _ = _wf()
        r = wf.create("hook", "CUSTOM_CSV_LOG", "HTTPS_PUSH_WEBHOOK")
        self.assertTrue(any("generate_feed_secret" in w for w in r.warnings))


class Update(unittest.TestCase):
    def test_masks_and_logtype_carry_over(self) -> None:
        wf, ad = _wf()
        fid = wf.create("hook", "CUSTOM_CSV_LOG", "HTTPS_PUSH_WEBHOOK").feed_id
        r = wf.update(fid, display_name="renamed", settings={"splitDelimiter": ","}, labels={"k": "v"}, namespace="ns")
        _, _, body, mask = ad.calls[-1]
        self.assertEqual(mask, "display_name,details.https_push_webhook_settings,details.asset_namespace,details.labels")
        self.assertEqual(body["details"]["logType"], f"{INST}/logTypes/CUSTOM_CSV_LOG")
        self.assertEqual((r.display_name, r.update_mask, r.previous_feed["displayName"]),
                         ("renamed", mask, "hook"))

    def test_refusals(self) -> None:
        wf, ad = _wf()
        fid = wf.create("hook", "CUSTOM_CSV_LOG", "HTTPS_PUSH_WEBHOOK").feed_id
        for kwargs, msg in (({}, "Nothing to update"), ({"display_name": "  "}, "empty"),
                            ({"feed_patch": {"state": "INACTIVE"}, "update_mask": "state"}, "enable_feed"),
                            ({"feed_patch": {"displayName": "x"}}, "explicit update_mask")):
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(ValueError, msg):
                wf.update(fid, **kwargs)
        self.assertFalse([c for c in ad.calls if c[0] == "update"])

    def test_feed_patch_passthrough(self) -> None:
        wf, ad = _wf()
        fid = wf.create("hook", "CUSTOM_CSV_LOG", "HTTPS_PUSH_WEBHOOK").feed_id
        wf.update(fid, feed_patch={"displayName": "y"}, update_mask="display_name")
        self.assertEqual(ad.calls[-1][2:], ({"displayName": "y"}, "display_name"))


class StateSecretDelete(unittest.TestCase):
    def test_enable_disable_idempotent(self) -> None:
        wf, ad = _wf()
        fid = wf.create("hook", "CUSTOM_CSV_LOG", "HTTPS_PUSH_WEBHOOK").feed_id
        r = wf.enable(fid)
        self.assertTrue(any("already ACTIVE" in w for w in r.warnings))
        self.assertNotIn(("enable", fid), ad.calls)
        r = wf.disable(fid)
        self.assertEqual((r.previous_state, r.state), ("ACTIVE", "INACTIVE"))

    def test_secret_requires_confirmation_and_push_feed(self) -> None:
        wf, ad = _wf()
        fid = wf.create("hook", "CUSTOM_CSV_LOG", "HTTPS_PUSH_WEBHOOK").feed_id
        with self.assertRaisesRegex(ValueError, "confirm_rotation"):
            wf.generate_secret(fid)
        r = wf.generate_secret(fid, confirm_rotation=True)
        self.assertEqual(len(r.secret or ""), 64)
        self.assertNotIn("s" * 64, json.dumps(r.feed))
        self.assertNotIn("s" * 64, repr(r))  # secret excluded from repr
        gcs = wf.create("g", "OKTA", "GOOGLE_CLOUD_STORAGE_V2", settings={"bucketUri": "gs://b"}).feed_id
        with self.assertRaisesRegex(ValueError, "HTTPS push"):
            wf.generate_secret(gcs, confirm_rotation=True)

    def test_delete_requires_confirm_and_returns_config(self) -> None:
        wf, ad = _wf()
        fid = wf.create("hook", "CUSTOM_CSV_LOG", "HTTPS_PUSH_WEBHOOK").feed_id
        with self.assertRaisesRegex(ValueError, "confirm=True"):
            wf.delete(fid)
        self.assertNotIn(("delete", fid), ad.calls)
        r = wf.delete(fid, confirm=True)
        self.assertEqual((r.state, r.previous_state, r.feed, r.previous_feed["displayName"]), (None, "ACTIVE", {}, "hook"))


class AdapterRequests(unittest.TestCase):
    def test_paths(self) -> None:
        ad = GoogleSecOpsAdapter.__new__(GoogleSecOpsAdapter)
        ad.project_number, ad.location, ad.customer_id = "123", "us", "cust"
        ad._request = MagicMock(return_value={"name": "x"})
        base = f"/v1alpha/{INST}/feeds"
        ad.create_feed({"displayName": "n"})
        self.assertEqual((ad._request.call_args.args, ad._request.call_args.kwargs["body"]), (("POST", base), {"displayName": "n"}))
        ad.update_feed("f1", {"displayName": "n"}, "display_name")
        self.assertEqual((ad._request.call_args.args, ad._request.call_args.kwargs["params"]),
                         (("PATCH", f"{base}/f1"), {"updateMask": "display_name"}))
        with self.assertRaises(ValueError):
            ad.update_feed("f1", {}, "")
        for method, suffix in ((ad.enable_feed, ":enable"), (ad.disable_feed, ":disable"),
                               (ad.generate_feed_secret, ":generateSecret")):
            method("f1")
            self.assertEqual(ad._request.call_args.args, ("POST", f"{base}/f1{suffix}"))
        ad.delete_feed("f1")
        self.assertEqual(ad._request.call_args.args, ("DELETE", f"{base}/f1"))
        with self.assertRaises(ValueError):
            ad.enable_feed("../x")


def _engine():
    from secops_engine_sdk import SecOpsEngine
    from secops_engine_sdk.engine.registry import WorkflowRegistry

    return SecOpsEngine(adapter=object(), custom_registry=WorkflowRegistry())


class Capabilities(unittest.TestCase):
    IDS = {"feed.create": "create_feed", "feed.update": "update_feed", "feed.delete": "delete_feed",
           "feed.enable": "enable_feed", "feed.disable": "disable_feed", "feed.generate_secret": "generate_feed_secret"}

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
        engine._wf_cache["_feed_lifecycle_wf"] = rec
        engine.delete_feed("f1", confirm=True)
        self.assertEqual(rec.delete.call_args.kwargs, {"feed_id": "f1", "confirm": True})
        engine.generate_feed_secret("f1", confirm_rotation=True)
        self.assertEqual(rec.generate_secret.call_args.kwargs, {"feed_id": "f1", "confirm_rotation": True})


class Cli(unittest.TestCase):
    def _run(self, argv: List[str], method: str, result: Any = None):
        from secops_engine_sdk.clients.cli.commands import ingestion as cli

        parser = argparse.ArgumentParser()
        cli.add_feed_parser(parser.add_subparsers(dest="command"))
        args = parser.parse_args(argv)
        engine = MagicMock()
        getattr(engine, method).return_value = result
        out = io.StringIO()
        with patch.object(cli, "make_engine", return_value=engine), redirect_stdout(out):
            cli.run_feed_cli(args)
        return out.getvalue(), getattr(engine, method)

    def test_create_with_settings_file_and_labels(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "s.json")
            json.dump({"bucketUri": "gs://b"}, open(path, "w"))
            res = FeedWriteResult(action="create", feed_id="f1", display_name="n", state="ACTIVE")
            text, m = self._run(["feed", "create", "--name", "n", "--log-type", "OKTA", "--source-type",
                                 "GOOGLE_CLOUD_STORAGE_V2", "--settings-file", path, "--label", "a=b"], "create_feed", res)
        self.assertEqual(m.call_args.args, ("n", "OKTA", "GOOGLE_CLOUD_STORAGE_V2"))
        self.assertEqual((m.call_args.kwargs["settings"], m.call_args.kwargs["labels"]), ({"bucketUri": "gs://b"}, {"a": "b"}))
        self.assertIn("[CREATE] feed f1", text)

    def test_generate_secret_requires_show_secret(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            self._run(["feed", "generate-secret", "f1", "--yes"], "generate_feed_secret")
        self.assertEqual(ctx.exception.code, 2)
        res = FeedWriteResult(action="generate_secret", feed_id="f1", secret="abc123")
        text, m = self._run(["feed", "generate-secret", "f1", "--yes", "--show-secret"], "generate_feed_secret", res)
        self.assertEqual(m.call_args.kwargs, {"confirm_rotation": True})
        self.assertIn("Secret     : abc123", text)

    def test_delete_passes_confirmation(self) -> None:
        res = FeedWriteResult(action="delete", feed_id="f1", previous_state="ACTIVE")
        _, m = self._run(["feed", "delete", "f1"], "delete_feed", res)
        self.assertEqual(m.call_args.kwargs, {"confirm": False})
        _, m = self._run(["feed", "delete", "f1", "--yes"], "delete_feed", res)
        self.assertEqual(m.call_args.kwargs, {"confirm": True})


if __name__ == "__main__":
    unittest.main()
