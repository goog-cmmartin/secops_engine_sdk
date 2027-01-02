"""Offline tests: persona-scoped agent writes, Gemini verdicts in triage, write-free dry runs."""

import unittest
from unittest.mock import MagicMock

from secops_engine_sdk import SecOpsEngine
from secops_engine_sdk.engine.agent_tools import (
    build_persona_toolset,
    build_registry_toolset,
    load_persona_agent_writes,
)
from secops_engine_sdk.engine.domain import (
    AlertTinaVerdict,
    CaseAlertSummary,
    CaseInvestigation,
    CasePriority,
    CaseStatus,
    CaseSummary,
    SearchSession,
    TinaInvestigation,
    TriageVerdict,
)
from secops_engine_sdk.engine.registry import WorkflowRegistry
from secops_engine_sdk.engine.workflows.case_triage import (
    _derive_verdict_and_recommendations,
    _fetch_tina_verdicts,
)

SIEM = "de_7e8f51d3-2222-cc79-12d9-b684226164a7"


def _engine() -> SecOpsEngine:
    return SecOpsEngine(adapter=object(), custom_registry=WorkflowRegistry())


def _names(tools) -> set:
    return {t._capability_id for t in tools}


class PersonaToolset(unittest.TestCase):
    def test_allowed_mutations_admit_only_named_writes(self) -> None:
        names = _names(build_registry_toolset(_engine(), allowed_mutations=["case.triage"]))
        self.assertIn("case.triage", names)
        self.assertNotIn("case.close", names)
        self.assertNotIn("case.ai_investigate", names)
        self.assertIn("case.investigate", names)  # reads unchanged

    def test_unknown_allowed_mutation_raises(self) -> None:
        with self.assertRaises(KeyError):
            build_registry_toolset(_engine(), allowed_mutations=["case.nope"])

    def test_tier1_persona_gets_triage_writes_and_close_but_not_response(self) -> None:
        names = _names(build_persona_toolset(_engine(), "tier1_analyst"))
        for cap in ("case.triage", "case.orchestrate_triage", "case.get_summary", "case.related_by_entity",
                    "case.detection.correlate", "case.ai_investigate", "case.comment", "case.assign", "case.close", "case.reopen"):
            self.assertIn(cap, names)
        for cap in ("alert.enrich", "case.remediation_plan.execute", "alert.remediation_plan.generate"):
            self.assertNotIn(cap, names)

    def test_tier2_adds_enrichment_and_investigation_trigger(self) -> None:
        self.assertTrue({"alert.enrich", "investigation.trigger"} <= set(load_persona_agent_writes("persona.tier2_analyst")))

    def test_persona_without_agent_writes_is_read_only(self) -> None:
        # detection_engineer now creates curated rule copies; platform_engineer has no writes
        self.assertEqual(load_persona_agent_writes("platform_engineer"), [])
        with self.assertRaises(KeyError):
            load_persona_agent_writes("persona.nobody")


def _verdict(tina, priority=CasePriority.CRITICAL, suspicious=None):
    return _derive_verdict_and_recommendations(
        status=CaseStatus.OPEN, priority=priority, highest_alert_priority=priority.value,
        suspicious_entities=suspicious or [], is_closed=False, alert_count=len(tina) or 1,
        tina_verdicts=tina,
    )


class TriageUsesGeminiVerdicts(unittest.TestCase):
    def test_true_positive_escalates_critical_case(self) -> None:
        tp = AlertTinaVerdict(case_alert_id="1", verdict="TRUE_POSITIVE", confidence="HIGH_CONFIDENCE", summary="Vault deleted.")
        verdict, summary, recs, stage = _verdict([tp])
        self.assertEqual((verdict, stage), (TriageVerdict.CRITICAL_ESCALATION, "Incident"))
        self.assertIn("TRUE_POSITIVE", summary)
        self.assertIn("Vault deleted.", summary)
        self.assertIn("true positive", recs[0])

    def test_low_confidence_true_positive_does_not_escalate(self) -> None:
        tp = AlertTinaVerdict(case_alert_id="1", verdict="TRUE_POSITIVE", confidence="LOW_CONFIDENCE")
        verdict, summary, _, _ = _verdict([tp], priority=CasePriority.MEDIUM)
        self.assertEqual(verdict, TriageVerdict.STANDARD_TRIAGE)
        self.assertIn("not conclusive", summary)

    def test_all_high_confidence_false_positives_suggest_closure(self) -> None:
        fps = [AlertTinaVerdict(case_alert_id=str(i), verdict="FALSE_POSITIVE", confidence="HIGH_CONFIDENCE", summary="Admin test.")
               for i in range(2)]
        verdict, _, recs, _ = _verdict(fps, priority=CasePriority.HIGH)
        self.assertEqual(verdict, TriageVerdict.LIKELY_FALSE_POSITIVE)
        self.assertIn("analyst approval", recs[0])

    def test_false_positive_with_suspicious_entity_is_not_downgraded(self) -> None:
        fp = AlertTinaVerdict(case_alert_id="1", verdict="FALSE_POSITIVE", confidence="HIGH_CONFIDENCE")
        verdict, _, _, _ = _verdict([fp], priority=CasePriority.HIGH, suspicious=["evil.example"])
        self.assertNotEqual(verdict, TriageVerdict.LIKELY_FALSE_POSITIVE)

    def test_no_investigation_recommends_trigger(self) -> None:
        _, _, recs, _ = _verdict([AlertTinaVerdict(case_alert_id="1", siem_alert_id=SIEM)], priority=CasePriority.HIGH)
        self.assertTrue(any("investigation.trigger" in r for r in recs))


class FetchTinaVerdicts(unittest.TestCase):
    def test_records_missing_id_and_api_errors(self) -> None:
        ok = CaseAlertSummary(name="cases/1/caseAlerts/10", identifier="x", display_name="a", priority="HIGH",
                              status="OPEN", raw={"siemAlertId": SIEM})
        no_id = CaseAlertSummary(name="cases/1/caseAlerts/11", identifier="EXTERNAL_ONLY", display_name="b",
                                 priority="HIGH", status="OPEN")
        wf = MagicMock()
        wf.execute.side_effect = [TinaInvestigation(name="inv/1", id="1", display_name="i", verdict="TRUE_POSITIVE",
                                                    confidence="HIGH_CONFIDENCE", summary="s")]
        out = _fetch_tina_verdicts([ok, no_id], wf)
        self.assertEqual((out[0].verdict, out[0].siem_alert_id), ("TRUE_POSITIVE", SIEM))
        self.assertIsNone(out[1].verdict)
        self.assertTrue(out[1].error)
        wf.execute.side_effect = RuntimeError("HTTP 503")
        self.assertIn("HTTP 503", _fetch_tina_verdicts([ok], wf)[0].error)


class AiInvestigationDryRunMakesNoWrites(unittest.TestCase):
    def test_dry_run_skips_summary_generation(self) -> None:
        from secops_engine_sdk.engine.workflows.case_ai_investigation import (
            SUMMARY_SKIPPED_DRY_RUN,
            InvestigateCaseWithAIWorkflow,
        )

        wf = InvestigateCaseWithAIWorkflow(adapter=MagicMock())
        inv = CaseInvestigation(case_id="1", name="cases/1", display_name="c", status=CaseStatus.OPEN,
                                priority=CasePriority.HIGH, stage="Triage", create_time=None, update_time=None,
                                assignee=None, alert_count=0)
        wf.investigate_workflow = MagicMock(**{"execute.return_value": inv})
        wf.case_summary_workflow = MagicMock(**{"execute.return_value": CaseSummary(case_id="1")})
        wf.search_udm_workflow = MagicMock(**{"execute.return_value": SearchSession(received_count=0)})
        wf.add_comment_workflow = MagicMock()
        result = wf.execute(case_id="1", dry_run=True, post_comment=True)
        wf.case_summary_workflow.execute.assert_not_called()
        wf.add_comment_workflow.execute.assert_not_called()
        self.assertEqual(result.summary_state, SUMMARY_SKIPPED_DRY_RUN)


class CorrelateDefault(unittest.TestCase):
    def test_wall_comment_is_opt_in(self) -> None:
        import inspect

        self.assertIs(inspect.signature(SecOpsEngine.correlate_silent_detections).parameters["post_wall_comment"].default, False)


class TriageWritesAreValidatedAndNonFatal(unittest.TestCase):
    def _wf(self, stages):
        from secops_engine_sdk.engine.workflows.case_triage import CaseTriageWorkflow

        adapter = MagicMock()
        adapter.list_case_stage_definitions.return_value = {"caseStageDefinitions": [{"displayName": s} for s in stages]}
        wf = CaseTriageWorkflow(adapter=adapter)
        inv = CaseInvestigation(case_id="1", name="cases/1", display_name="c", status=CaseStatus.OPEN,
                                priority=CasePriority.CRITICAL, stage="Analysis", create_time=None, update_time=None,
                                assignee=None, alert_count=0)
        wf.investigate_workflow = MagicMock(**{"execute.return_value": inv})
        return wf, adapter

    def test_undefined_stage_is_skipped_with_reason(self) -> None:
        wf, adapter = self._wf(["Triage", "Analysis", "Contain"])
        res = wf.execute("1", fetch_summary=False, search_precedents=False, include_tina=False, apply_stage_update=True)
        adapter.update_case.assert_not_called()
        self.assertIn("not a case stage on this tenant", res.write_errors["stage_update"])
        self.assertEqual(res.stage, "Analysis")

    def test_defined_stage_uses_tenant_spelling(self) -> None:
        wf, adapter = self._wf(["triage", "INVESTIGATION"])
        res = wf.execute("1", fetch_summary=False, search_precedents=False, include_tina=False, apply_stage_update=True)
        adapter.update_case.assert_called_once_with(case_id="1", updates={"stage": "INVESTIGATION"}, update_mask="stage")
        self.assertEqual((res.stage, res.write_errors), ("INVESTIGATION", {}))

    def test_comment_failure_keeps_the_assessment(self) -> None:
        wf, adapter = self._wf([])
        adapter.create_case_comment.side_effect = RuntimeError("HTTP 500")
        res = wf.execute("1", fetch_summary=False, search_precedents=False, include_tina=False, post_comment=True)
        self.assertIn("HTTP 500", res.write_errors["comment"])
        self.assertTrue(res.triage_summary)


class PriorityFilters(unittest.TestCase):
    def test_unknown_priority_raises_before_any_call(self) -> None:
        from secops_engine_sdk.engine.facade._helpers import _filter_priorities

        self.assertEqual(_filter_priorities(["low", CasePriority.HIGH]), ["LOW", "HIGH"])
        with self.assertRaises(ValueError):
            _filter_priorities(["INFO"])


if __name__ == "__main__":
    unittest.main()
