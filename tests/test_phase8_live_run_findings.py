"""Hermetic regression tests for bugs found in the first live run against a demo tenant.

Covers:
- Production code must not import the `tests` package (it installed the offline network guard and
  blocked every live CLI call made from the repo root); enforced by the CI layer gate.
- fetch_enriched_event accepts real standard-base64 event IDs containing '/' and '+'.
- A missing google-genai package is reported as such, not as missing credentials.
- set_case_stage validates the stage against the tenant's stage definitions (an unknown stage
  made the API return an opaque HTTP 500 in the live write run).
"""

from __future__ import annotations

import asyncio
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter
import scripts.ci_checks as ci_checks


def _bare_adapter() -> GoogleSecOpsAdapter:
    ad = GoogleSecOpsAdapter.__new__(GoogleSecOpsAdapter)
    ad.project_id = "proj-test"
    ad.project_number = "123456789"
    ad.location = "us"
    ad.customer_id = "00000000-0000-0000-0000-000000000001"
    ad.api_base = "https://us-chronicle.googleapis.com"
    ad.default_timeout = 5.0
    return ad


class ProductionDoesNotImportTestsTest(unittest.TestCase):
    def test_layer_gate_rejects_tests_import_in_production(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad = root / "secops_engine_sdk" / "adapters" / "bad.py"
            bad.parent.mkdir(parents=True)
            bad.write_text("from tests import live_guard\n", encoding="utf-8")
            ok = root / "secops_engine_sdk" / "agents" / "fine.py"
            ok.parent.mkdir(parents=True)
            ok.write_text("import json\n", encoding="utf-8")
            with patch.object(ci_checks, "REPO_ROOT", root), \
                    patch.object(ci_checks, "_iter_repo_files", return_value=[bad, ok]):
                errors = ci_checks.check_layer_boundaries()
        self.assertEqual(len(errors), 1)
        self.assertIn("secops_engine_sdk/adapters/bad.py", errors[0])

    def test_repo_production_code_has_no_tests_imports(self):
        self.assertEqual(ci_checks.check_layer_boundaries(), [])


class EnrichedEventIdTest(unittest.TestCase):
    def test_standard_base64_ids_are_accepted_and_made_url_safe(self):
        ad = _bare_adapter()
        ad._request = MagicMock(return_value={"udm": {"metadata": {}}})
        ad.fetch_enriched_event("AAAAABYDDZVJA4m8V/lq/7kBeacAAAAADgAAAAAAAAA=")
        path = ad._request.call_args.args[1]
        self.assertIn("/events/AAAAABYDDZVJA4m8V_lq_7kBeacAAAAADgAAAAAAAAA:fetchEnrichedEvent", path)
        ad.fetch_enriched_event("ab+cd")
        self.assertIn("/events/ab-cd:fetchEnrichedEvent", ad._request.call_args.args[1])

    def test_injection_attempts_are_rejected(self):
        ad = _bare_adapter()
        ad._request = MagicMock()
        for bad in ("abc?alt=x", "abc#frag", "../x", "a%2fb", "a b", ""):
            with self.assertRaises(ValueError, msg=bad):
                ad.fetch_enriched_event(bad)
        ad._request.assert_not_called()


class MissingGenaiMessageTest(unittest.TestCase):
    def test_missing_google_genai_is_reported_explicitly(self):
        import secops_engine_sdk.agents.core.base_adk_agent as base
        from secops_engine_sdk.agents.generated.rule_troubleshooter import RuleTroubleshooterAgent

        agent = RuleTroubleshooterAgent(engine=None)
        with patch.object(base, "genai", None):
            msg = asyncio.run(agent.chat("hello"))
        self.assertIn("google-genai", msg.content)
        self.assertNotIn("requires Google Cloud ADC", msg.content)



class CaseStageValidationTest(unittest.TestCase):
    def _wf(self):
        from secops_engine_sdk.engine.workflows.case_actions import SetCaseStageWorkflow

        adapter = MagicMock()
        adapter.list_case_stage_definitions.return_value = {
            "caseStageDefinitions": [{"displayName": "Triage"}, {"displayName": "Analysis"}]
        }
        wf = SetCaseStageWorkflow(adapter=adapter)
        wf.update_workflow = MagicMock()
        return wf

    def test_unknown_stage_is_rejected_before_update(self):
        wf = self._wf()
        with self.assertRaisesRegex(ValueError, "Triage"):
            wf.execute(case_id="1", stage="Assessment")
        wf.update_workflow.execute.assert_not_called()

    def test_stage_name_is_canonicalised(self):
        wf = self._wf()
        wf.execute(case_id="1", stage="  analysis ")
        self.assertEqual(wf.update_workflow.execute.call_args.kwargs["stage"], "Analysis")


if __name__ == "__main__":
    unittest.main()
