"""Hermetic tests for the Phase 2 package layout, packaged data and the local state root."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
import tomllib
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
FORMER_TOP_LEVEL = ("engine", "adapters", "agents", "clients", "runbooks", "knowledge", "schemas")


class PackageLayoutTest(unittest.TestCase):
    def test_no_former_top_level_packages_remain(self):
        for name in FORMER_TOP_LEVEL:
            self.assertFalse((REPO_ROOT / name).exists(), f"{name}/ should live under secops_engine_sdk/")
            self.assertTrue((REPO_ROOT / "secops_engine_sdk" / name).is_dir(), name)

    def test_only_the_sdk_package_is_packaged(self):
        cfg = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(cfg["tool"]["setuptools"]["packages"]["find"]["include"], ["secops_engine_sdk*"])
        scripts = cfg["project"]["scripts"]
        self.assertTrue(all(v.startswith("secops_engine_sdk.") for v in scripts.values()), scripts)

    def test_lazy_top_level_exports(self):
        import secops_engine_sdk as sdk

        self.assertEqual(sdk.SecOpsEngine.__module__, "secops_engine_sdk.engine.facade.engine")
        self.assertEqual(sdk.GoogleSecOpsAdapter.__module__, "secops_engine_sdk.adapters.google_secops")
        with self.assertRaises(AttributeError):
            _ = sdk.engine_that_does_not_exist


class PackagedDataTest(unittest.TestCase):
    def test_package_path_finds_shipped_data(self):
        from secops_engine_sdk._resources import package_path

        self.assertTrue(package_path("knowledge", "index.md").is_file())
        self.assertTrue(package_path("schemas", "protos", "udm.proto").is_file())
        self.assertTrue(package_path("clients", "web", "static", "index.html").is_file())
        self.assertTrue(package_path("engine", "data", "mitre").is_dir())

    def test_package_path_raises_for_missing_data(self):
        from secops_engine_sdk._resources import package_path

        with self.assertRaises(FileNotFoundError):
            package_path("knowledge", "no-such-file.md")


class StateRootTest(unittest.TestCase):
    def test_default_and_override(self):
        from secops_engine_sdk.state import state_root

        with mock.patch.dict(os.environ, {"SECOPS_STATE_ROOT": ""}):
            self.assertEqual(state_root(), (Path.home() / ".secops" / "state").resolve())
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {"SECOPS_STATE_ROOT": td}):
            self.assertEqual(state_root(), Path(td).resolve())

    def test_dotenv_cannot_set_state_root(self):
        from secops_engine_sdk.engine.config import _DOTENV_FORBIDDEN_KEYS

        self.assertIn("SECOPS_STATE_ROOT", _DOTENV_FORBIDDEN_KEYS)

    def test_local_components_default_to_state_root(self):
        from secops_engine_sdk.agents.core.evidence_store import LocalFileEvidenceStore
        from secops_engine_sdk.agents.core.knowledge_store import LocalKnowledgeStore
        from secops_engine_sdk.agents.core.work_queue import LocalWorkQueue
        from secops_engine_sdk.clients.web.chat_engine import ChatStore

        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {"SECOPS_STATE_ROOT": td}):
            root = Path(td).resolve()
            self.assertEqual(LocalWorkQueue().queue_dir, root / "work_queue")
            self.assertEqual(Path(LocalFileEvidenceStore().base_dir), root / "evidence_fabric")
            self.assertEqual(LocalKnowledgeStore().state_dir, root / "knowledge")
            self.assertEqual(ChatStore().chat_dir, root / "chat")


if __name__ == "__main__":
    unittest.main()
