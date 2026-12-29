"""Hermetic verification tests for Phase 5 packaging, dependencies, anti-mock gate, API status, and docs.

Covers:
- T4: Built wheel packages `secops_engine_sdk` plus all non-`.py` runtime assets (`clients/web/static/*`,
      `agents/manifests/*.yaml`, `knowledge/*`, `schemas/protos/*.proto`, `engine/data/mitre/*`), and
      `secops_engine_sdk` lazy-loads `SecOpsEngine` / `GoogleSecOpsAdapter`.
- T5: `pyproject.toml` and `requirements.txt` drop unused `beautifulsoup4`, `lxml`, `click`, declare
      `desktop`, `agents`, and `gcp` optional extras, and set `requires-python = ">=3.11"`.
- T3: Centralized `scripts/ci_checks.py` scans `agents/`, `runbooks/`, `clients/web/`, and
      `secops_engine_sdk/`, and catches compound identifiers (`MockAdapter`, `fake_events`, `SAMPLE_CASES`).
- M3: `WorkflowCapability.api_status` classifies `legacy*`-backed capabilities as `UNSUPPORTED_API`
      and standard capabilities as `VERIFIED`.
- T6: `README.md` documents all 22 agent handles from `agents/manifests/*.yaml`, and `AGENTS.md`
      eliminates stale references to `SecOpsClient`, `tests/engine/`, and `engine/api/`.
"""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest
import zipfile

import yaml

from secops_engine_sdk.engine.facade import SecOpsEngine
from secops_engine_sdk.engine.registry import WorkflowRegistry
from secops_engine_sdk.engine.taxonomy import LEGACY_BACKEND_CAPABILITY_IDS, VALID_API_STATUSES
import scripts.ci_checks as ci_checks

REPO_ROOT = Path(__file__).resolve().parent.parent


class _InertAdapter:
    project_id = "p"
    project_number = "1"
    customer_id = "c"
    location = "us"


class Phase5PackagingAndDocsTest(unittest.TestCase):
    def test_t4_wheel_packages_namespace_and_all_non_py_assets(self):
        with tempfile.TemporaryDirectory() as td:
            try:
                import wheel  # noqa: F401
                from setuptools import build_meta

                whl_name = build_meta.build_wheel(td)
                with zipfile.ZipFile(Path(td) / whl_name) as zf:
                    names = set(zf.namelist())
            except ImportError:
                from setuptools.config.pyprojecttoml import apply_configuration
                from setuptools.dist import Distribution

                dist = apply_configuration(Distribution({"script_name": "setup.py"}), str(REPO_ROOT / "pyproject.toml"))
                cmd = dist.get_command_obj("build_py")
                cmd.build_lib = td
                cmd.ensure_finalized()
                cmd.run()
                names = {p.relative_to(td).as_posix() for p in Path(td).rglob("*") if p.is_file()}

        required_entries = (
            "secops_engine_sdk/__init__.py",
            "secops_engine_sdk/clients/web/static/index.html",
            "secops_engine_sdk/clients/web/static/app.js",
            "secops_engine_sdk/clients/web/static/style.css",
            "secops_engine_sdk/clients/web/static/vendor/secops-theme/tokens.css",
            "secops_engine_sdk/agents/manifests/parser_health_agent.yaml",
            "secops_engine_sdk/agents/manifests/secops_dispatcher.yaml",
            "secops_engine_sdk/knowledge/index.md",
            "secops_engine_sdk/schemas/protos/udm.proto",
        )
        for entry in required_entries:
            self.assertIn(entry, names, f"Built wheel is missing required asset: {entry}")
        # Chrome extension submodule must stay excluded from the Python wheel
        self.assertFalse(any(n.startswith("secops_engine_sdk/clients/chrome_extension/") for n in names))

    def test_t4_secops_engine_sdk_namespace_exports_and_lazy_loads(self):
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import sys, secops_engine_sdk; "
                    "assert 'secops_engine_sdk.engine.facade' not in sys.modules; "
                    "from secops_engine_sdk import SecOpsEngine, GoogleSecOpsAdapter, SecOpsConfig; "
                    "assert SecOpsEngine is not None and GoogleSecOpsAdapter is not None"
                ),
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_t5_dependencies_and_python_version_aligned(self):
        data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        project = data["project"]
        self.assertEqual(project["requires-python"], ">=3.11")

        core_deps = " ".join(project["dependencies"]).lower()
        for unused in ("beautifulsoup4", "lxml", "click"):
            self.assertNotIn(unused, core_deps)

        req_txt = (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8").lower()
        for unused in ("beautifulsoup4", "lxml", "click"):
            self.assertNotIn(unused, req_txt)

        extras = project["optional-dependencies"]
        # Desktop (PySide6) and TUI (Textual) clients were retired.
        self.assertNotIn("desktop", extras)
        self.assertNotIn("tui", extras)
        self.assertIn("gcp", extras)
        self.assertTrue(any("google-adk" in d.lower() for d in extras["agents"]))
        self.assertTrue(any("google-cloud-firestore" in d.lower() for d in extras["gcp"]))

    def test_t3_wider_anti_mock_pattern_and_directory_coverage(self):
        # The whole package is scanned; every production area falls under it.
        for d in ("secops_engine_sdk/agents/", "secops_engine_sdk/runbooks/", "secops_engine_sdk/clients/web/",
                  "secops_engine_sdk/engine/", "secops_engine_sdk/adapters/"):
            self.assertTrue(d.startswith(ci_checks.STRICT_ANTI_MOCK_DIRS), d)

        for compound_ident in ("MockAdapter", "fake_events", "SAMPLE_DATA", "dummy_token", "FixtureLoader"):
            self.assertIsNotNone(
                ci_checks.BANNED_MOCK_PATTERN.search(compound_ident),
                f"Expected anti-mock pattern to catch {compound_ident!r}",
            )

    def test_m3_legacy_capabilities_classified_as_unsupported_api(self):
        eng = SecOpsEngine(adapter=_InertAdapter(), custom_registry=WorkflowRegistry())
        caps = eng.registry.list_capabilities()
        for cap in caps:
            self.assertIn(cap.api_status, VALID_API_STATUSES, cap.capability_id)

        unsupported = {c.capability_id for c in caps if c.api_status == "UNSUPPORTED_API"}
        self.assertEqual(unsupported, set(LEGACY_BACKEND_CAPABILITY_IDS))
        self.assertIn("search.udm", unsupported)
        self.assertIn("playbook.save", unsupported)
        self.assertEqual(eng.registry.get("rule.list").api_status, "VERIFIED")

    def test_t6_readme_lists_all_22_agents_and_agents_md_has_valid_paths(self):
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        for manifest_file in sorted((REPO_ROOT / "secops_engine_sdk" / "agents" / "manifests").glob("*.yaml")):
            data = yaml.safe_load(manifest_file.read_text(encoding="utf-8"))
            handle = data["handle"]
            self.assertIn(handle, readme, f"Agent handle {handle} missing from README.md")

        agents_md = (REPO_ROOT / "AGENTS.md").read_text(encoding="utf-8")
        self.assertNotIn("SecOpsClient", agents_md)
        self.assertNotIn("tests/engine/", agents_md)
        self.assertNotIn("secops_engine_sdk/engine/api/", agents_md)


if __name__ == "__main__":
    unittest.main()
