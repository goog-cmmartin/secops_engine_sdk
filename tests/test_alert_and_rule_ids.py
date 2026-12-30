"""Alert and rule identifiers: CaseAlertSummary.case_id / case_alert_id, investigate_alert
addressing, AI-investigation escalation by numeric case-alert ID, RuleDetail.rule_name."""

import unittest
from unittest.mock import MagicMock

from secops_engine_sdk.engine.domain import (
    CaseAlertSummary,
    CaseInvestigation,
    CasePriority,
    CaseStatus,
    CaseSummary,
    RuleDetail,
    SearchSession,
)

FULL = "projects/p/locations/us/instances/i/cases/28580/caseAlerts/132676"
SIEM_IDENTIFIER = "SCC: INHIBIT SYSTEM RECOVERY: DELETED GOOGLE CLOUD BACKUP AND DR VAULT"


def _alert(name: str = FULL, identifier: str = SIEM_IDENTIFIER) -> CaseAlertSummary:
    return CaseAlertSummary(name=name, identifier=identifier, display_name="d", priority="HIGH", status="OPEN")


def _engine():
    from secops_engine_sdk import SecOpsEngine
    from secops_engine_sdk.engine.registry import WorkflowRegistry

    engine = SecOpsEngine(adapter=object(), custom_registry=WorkflowRegistry())
    recorder = MagicMock()
    engine._wf_cache["_investigate_alert_wf"] = recorder
    return engine, recorder


class CaseAlertIdsOffline(unittest.TestCase):
    def test_ids_parsed_from_resource_name(self) -> None:
        a = _alert()
        self.assertEqual((a.case_id, a.case_alert_id), ("28580", "132676"))
        self.assertEqual(a.alert_id, SIEM_IDENTIFIER)  # unchanged meaning: external identifier
        rel = _alert(name="cases/7/caseAlerts/9")
        self.assertEqual((rel.case_id, rel.case_alert_id), ("7", "9"))
        bare = _alert(name="", identifier="x")
        self.assertEqual((bare.case_id, bare.case_alert_id), (None, None))


class InvestigateAlertAddressingOffline(unittest.TestCase):
    def test_accepts_resource_names(self) -> None:
        engine, wf = _engine()
        for name in (FULL, "cases/28580/caseAlerts/132676", "/" + FULL):
            engine.investigate_alert(name)
            self.assertEqual(wf.execute.call_args.kwargs["alert_name"], name)

    def test_accepts_case_and_numeric_alert_id(self) -> None:
        engine, wf = _engine()
        a = _alert()
        engine.investigate_alert(case_id=a.case_id, alert_id=a.case_alert_id)
        self.assertEqual(wf.execute.call_args.kwargs["alert_name"], "cases/28580/caseAlerts/132676")
        engine.investigate_alert(case_id=28580, alert_id=132676)
        self.assertEqual(wf.execute.call_args.kwargs["alert_name"], "cases/28580/caseAlerts/132676")

    def test_rejects_external_identifier_with_guidance(self) -> None:
        engine, wf = _engine()
        a = _alert()
        for bad_call in (
            lambda: engine.investigate_alert(a.alert_id),
            lambda: engine.investigate_alert("SDL_C_rule__RULE_DETECTION"),
            lambda: engine.investigate_alert("132676"),  # a bare ID would address a case, not an alert
            lambda: engine.investigate_alert(case_id="28580", alert_id=a.alert_id),
            lambda: engine.investigate_alert(case_id="28580"),
            lambda: engine.investigate_alert(FULL, case_id="28580", alert_id="1"),
        ):
            with self.subTest(), self.assertRaises(ValueError) as ctx:
                bad_call()
            if "not both" not in str(ctx.exception):
                self.assertIn("case_alert_id", str(ctx.exception))
        wf.execute.assert_not_called()


class AiInvestigationEscalationOffline(unittest.TestCase):
    def _workflow(self, alert_name: str):
        from secops_engine_sdk.engine.workflows.case_ai_investigation import InvestigateCaseWithAIWorkflow

        wf = InvestigateCaseWithAIWorkflow(adapter=MagicMock())
        inv = CaseInvestigation(
            case_id="28580", name="cases/28580", display_name="c", status=CaseStatus.OPEN,
            priority=CasePriority.HIGH, stage="Triage", create_time=None, update_time=None,
            assignee=None, alert_count=1,
        )
        inv.alerts = [_alert(name=alert_name)]
        wf.investigate_workflow = MagicMock(**{"execute.return_value": inv})
        wf.case_summary_workflow = MagicMock(**{"execute.return_value": CaseSummary(case_id="28580", state="SUCCESSFUL", summary="")})
        wf.search_udm_workflow = MagicMock(**{"execute.return_value": SearchSession(received_count=0)})
        wf.incident_workflow = MagicMock()
        wf.update_alert_workflow = MagicMock()
        wf.add_comment_workflow = MagicMock()
        return wf

    def test_escalation_uses_numeric_case_alert_id(self) -> None:
        """Regression: the external SIEM identifier was passed to caseAlerts/<id> updates."""
        wf = self._workflow(FULL)
        result = wf.execute(case_id="28580", escalate_alert_priority="CRITICAL")
        wf.update_alert_workflow.execute.assert_called_once_with(
            case_id="28580", alert_id="132676", priority="CRITICAL"
        )
        self.assertEqual(result.primary_alert_id, "132676")
        self.assertTrue(result.alert_escalated)

    def test_missing_case_alert_id_refuses_before_any_write(self) -> None:
        wf = self._workflow("not-a-resource-name")
        with self.assertRaises(RuntimeError):
            wf.execute(case_id="28580", escalate_incident=True, escalate_alert_priority="CRITICAL")
        wf.incident_workflow.execute.assert_not_called()
        wf.update_alert_workflow.execute.assert_not_called()

    def test_dry_run_does_not_need_an_id(self) -> None:
        wf = self._workflow("not-a-resource-name")
        result = wf.execute(case_id="28580", escalate_alert_priority="CRITICAL", dry_run=True)
        self.assertIsNone(result.primary_alert_id)
        wf.update_alert_workflow.execute.assert_not_called()


class RuleDetailNamesOffline(unittest.TestCase):
    def test_rule_id_and_rule_name(self) -> None:
        import dataclasses

        kwargs = {f.name: None for f in dataclasses.fields(RuleDetail)
                  if f.default is dataclasses.MISSING and f.default_factory is dataclasses.MISSING}  # type: ignore[misc]
        kwargs.update(name="projects/p/locations/us/instances/i/rules/ru_abc", display_name="My Rule")
        rule = RuleDetail(**kwargs)
        self.assertEqual(rule.rule_id, "ru_abc")
        self.assertEqual(rule.rule_name, "My Rule")


if __name__ == "__main__":
    unittest.main()
