"""Offline tests: playbook instance lookup by any alert reference; IR and Tier 2 write scopes."""

import unittest
from unittest.mock import MagicMock

from secops_engine_sdk import SecOpsEngine
from secops_engine_sdk.engine.agent_tools import build_persona_toolset
from secops_engine_sdk.engine.registry import WorkflowRegistry
from secops_engine_sdk.engine.workflows.playbook import GetAlertPlaybookInstancesWorkflow

GID = "SCC: Inhibit System Recovery: Deleted Vaultka4xKFTBjcS+YGIRCKDulaALQ51t+KOvZP74Ae7kcQI=_fc9a9924-d8c8"
IDENT = "SCC: INHIBIT SYSTEM RECOVERY: DELETED VAULT_GCHRONICLE_DE_A288DD7C-4554-10BF-AF67-27DBB7388F3B__GCTI"


def _wf():
    adapter = MagicMock()
    adapter.list_case_alerts.return_value = [
        {"name": "projects/p/cases/28818/caseAlerts/134023", "identifier": IDENT, "alertGroupIdentifier": GID},
    ]
    return GetAlertPlaybookInstancesWorkflow(adapter=adapter), adapter


class PlaybookAlertResolution(unittest.TestCase):
    def test_long_alert_identifier_resolves_to_group_identifier(self) -> None:
        """Regression: a long identifier with underscores was sent as if it were the group ID."""
        wf, _ = _wf()
        for ref in (IDENT, IDENT.lower(), "134023", "projects/p/cases/28818/caseAlerts/134023", GID):
            self.assertEqual(wf._resolve_alert_identifier("28818", ref), GID, ref)

    def test_unknown_alert_raises_instead_of_empty_result(self) -> None:
        wf, adapter = _wf()
        with self.assertRaises(ValueError) as ctx:
            wf.execute(case_id="28818", alert_identifier="not-an-alert")
        self.assertIn("134023", str(ctx.exception))
        adapter.get_workflow_instances_cards.assert_not_called()


def _names(persona: str) -> set:
    engine = SecOpsEngine(adapter=object(), custom_registry=WorkflowRegistry())
    return {t._capability_id for t in build_persona_toolset(engine, persona)}


class IncidentWriteScopes(unittest.TestCase):
    def test_incident_responder_can_declare_and_manage_but_not_execute(self) -> None:
        names = _names("incident_responder")
        for cap in ("case.set_incident", "case.set_stage", "case.assign", "case.comment",
                    "case.evidence.attach", "alert.remediation_plan.generate", "case.close", "case.reopen"):
            self.assertIn(cap, names)
        for cap in ("case.remediation_plan.execute", "case.remediation_plan.actions.add"):
            self.assertNotIn(cap, names)

    def test_only_tier2_and_ir_declare_incidents(self) -> None:
        self.assertIn("case.set_incident", _names("tier2_analyst"))
        self.assertNotIn("case.set_incident", _names("tier1_analyst"))


if __name__ == "__main__":
    unittest.main()
