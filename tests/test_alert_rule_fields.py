"""Case alert rule fields: rule_name is the rule display name (ruleGenerator) and rule_id the
rule ID (sourceRuleIdentifier, ur_/ru_), for both CaseAlertSummary (investigate_case) and
AlertInvestigation (investigate_alert). Field meanings verified live 2026-12-31."""

import unittest
from typing import Any, Dict

from secops_engine_sdk.engine.workflows.alert_investigation import InvestigateAlertWorkflow
from secops_engine_sdk.engine.workflows.case_investigation import InvestigateCaseWorkflow

NAME = "projects/p/locations/us/instances/c/cases/28695/caseAlerts/133348"
ALERT: Dict[str, Any] = {
    "name": NAME, "identifier": "VSSADMIN_GCHRONICLE_DE_99E27D2B-55EF-BB89-0AA3-41E94ACB330C__GCTI_FINDING",
    "displayName": "VSSADMIN DELETE ALL VOLUME SHADOW COPIES",
    "ruleGenerator": "Vssadmin Delete All Volume Shadow Copies",
    "sourceRuleIdentifier": "ur_2c3965ee-3c2b-458b-8cd8-e4f1c4fada62",
}
SOAR_ALERT: Dict[str, Any] = {"name": NAME, "identifier": "PHISHING_EML_1", "displayName": "Phishing email"}


class Adapter:
    def __init__(self, alert: Dict[str, Any]) -> None:
        self.alert = alert

    def get_case_alert(self, name):
        return self.alert

    def list_alert_entities(self, name):
        return []

    def get_case(self, case_id):
        return {"name": "cases/28695", "displayName": "c", "priority": "PRIORITY_HIGH", "status": "OPENED"}

    def list_case_alerts(self, case_id):
        return [self.alert]

    def list_case_comments(self, case_id, **kw):
        return []


class AlertInvestigationFields(unittest.TestCase):
    def test_name_and_id(self) -> None:
        inv = InvestigateAlertWorkflow(Adapter(ALERT)).execute(NAME, include_events=False)
        self.assertEqual(inv.rule_name, "Vssadmin Delete All Volume Shadow Copies")
        self.assertEqual(inv.rule_id, "ur_2c3965ee-3c2b-458b-8cd8-e4f1c4fada62")

    def test_alert_without_rule(self) -> None:
        inv = InvestigateAlertWorkflow(Adapter(SOAR_ALERT)).execute(NAME, include_events=False)
        self.assertEqual((inv.rule_name, inv.rule_id), ("Phishing email", None))


class CaseAlertSummaryFields(unittest.TestCase):
    def _alerts(self, alert: Dict[str, Any]):
        return InvestigateCaseWorkflow(Adapter(alert)).execute("28695").alerts

    def test_name_and_id(self) -> None:
        (a,) = self._alerts(ALERT)
        self.assertEqual((a.rule_name, a.rule_id),
                         ("Vssadmin Delete All Volume Shadow Copies", "ur_2c3965ee-3c2b-458b-8cd8-e4f1c4fada62"))

    def test_alert_without_rule(self) -> None:
        (a,) = self._alerts(SOAR_ALERT)
        self.assertEqual((a.rule_name, a.rule_id), ("Phishing email", None))


if __name__ == "__main__":
    unittest.main()
