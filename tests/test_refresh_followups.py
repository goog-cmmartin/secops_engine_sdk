"""Offline tests for the knowledge-refresh follow-ups: persona parameter pinning, Cloud Monitoring
helpers on exact metric types, data table lineage, rule health chart warnings (2027-01-02)."""

import inspect
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock

from secops_engine_sdk.engine.agent_tools import build_persona_toolset, load_persona_pinned_params
from secops_engine_sdk.engine.facade import SecOpsEngine
from secops_engine_sdk.engine.registry import WorkflowRegistry
from secops_engine_sdk.engine.workflows.data_table_health import AuditDataTableHealthWorkflow, _rule_id
from secops_engine_sdk.engine.workflows.gcp_monitoring_query import (
    CHRONICLE_AGENT_METRICS,
    GcpMonitoringQueryWorkflow,
)


class _Adapter:
    """Minimal adapter: records Monitoring queries; everything else is inert."""

    project_id = "p"

    def __init__(self):
        self.last_query = {}

    def query_cloud_monitoring_time_series(self, **kw):
        self.last_query = kw
        return {"timeSeries": []}

    def __getattr__(self, name):
        return MagicMock()


def _engine():
    return SecOpsEngine(adapter=_Adapter(), custom_registry=WorkflowRegistry())


class Pinning(unittest.TestCase):
    def test_tier1_ai_investigate_escalation_is_pinned_and_hidden(self) -> None:
        self.assertEqual(load_persona_pinned_params("tier1_analyst"),
                         {"case.ai_investigate": {"escalate_incident": False, "escalate_alert_priority": None}})
        tools = {t.__name__: t for t in build_persona_toolset(_engine(), "tier1_analyst")}
        tool = tools["ai_investigate_case"]
        params = inspect.signature(tool).parameters
        self.assertNotIn("escalate_incident", params)
        self.assertNotIn("escalate_alert_priority", params)
        self.assertIn("dry_run", params)
        with self.assertRaises(PermissionError):
            tool(case_id="1", escalate_incident=True)

    def test_pinned_values_reach_the_handler(self) -> None:
        eng = _engine()
        cap = eng.registry.get("case.ai_investigate")
        seen = {}
        original = cap.handler
        cap.handler = lambda **kw: seen.update(kw) or {}
        cap.handler.__signature__ = inspect.signature(original)
        try:
            tool = {t.__name__: t for t in build_persona_toolset(eng, "tier1_analyst", serialize_result=False)}["ai_investigate_case"]
            tool(case_id="1")
        finally:
            cap.handler = original
        self.assertEqual((seen["escalate_incident"], seen["escalate_alert_priority"]), (False, None))

    def test_tier2_keeps_escalation_and_side_effects_are_declared(self) -> None:
        eng = _engine()
        tool = {t.__name__: t for t in build_persona_toolset(eng, "tier2_analyst")}["ai_investigate_case"]
        self.assertIn("escalate_incident", inspect.signature(tool).parameters)
        effects = eng.registry.get("case.ai_investigate").side_effects
        self.assertIn("sets_incident_flag", effects)
        self.assertIn("changes_alert_priority", effects)

    def test_tier2_can_set_alert_priority_and_hunts_run_as_caller(self) -> None:
        from secops_engine_sdk.engine.agent_tools import load_persona_agent_writes
        self.assertIn("case_alert.set_priority", load_persona_agent_writes("tier2_analyst"))
        self.assertNotIn("case_alert.set_priority", load_persona_agent_writes("tier1_analyst"))
        for persona in ("threat_hunter", "ti_analyst"):
            tool = {t.__name__: t for t in build_persona_toolset(_engine(), persona)}["run_threat_hunt"]
            self.assertNotIn("soar_user", inspect.signature(tool).parameters)
            self.assertEqual(tool._pinned_params, {"soar_user": None})
            with self.assertRaises(PermissionError):
                tool(target_type="campaign", target="CAMP.26.273", soar_user="someone@example.com", confirm=True)

    def test_unknown_pinned_parameter_raises(self) -> None:
        from secops_engine_sdk.engine.agent_tools import build_registry_toolset
        with self.assertRaises(ValueError):
            build_registry_toolset(_engine(), capability_ids=["case.investigate"],
                                   pinned_params={"case.investigate": {"nope": 1}})


class Monitoring(unittest.TestCase):
    def setUp(self) -> None:
        self.ad = _Adapter()
        self.wf = GcpMonitoringQueryWorkflow(self.ad)

    def test_no_starts_with_filters_remain(self) -> None:
        self.wf.query_chronicle_ingestion_metrics()
        self.wf.query_chronicle_normalizer_metrics(log_type="WINEVTLOG", group_by_log_type=True)
        flt = self.ad.last_query["filter_str"]
        self.assertIn('metric.type = "chronicle.googleapis.com/normalizer/log/record_count"', flt)
        self.assertIn('resource.label.log_type = "WINEVTLOG"', flt)
        self.assertEqual(self.ad.last_query["group_by_fields"], ["metric.label.state", "resource.label.log_type"])
        for metric in CHRONICLE_AGENT_METRICS:
            self.wf.query_chronicle_agent_metrics(metric=metric)
            self.assertNotIn("starts_with", self.ad.last_query["filter_str"])

    def test_api_metrics_counts_through_facade(self) -> None:
        eng = SecOpsEngine(adapter=self.ad, custom_registry=WorkflowRegistry())
        eng.get_chronicle_api_metrics(as_counts=True, group_by_response_class=True)
        self.assertEqual(self.ad.last_query["per_series_aligner"], "ALIGN_SUM")
        self.assertEqual(self.ad.last_query["group_by_fields"], ["metric.label.response_code_class"])
        eng.get_chronicle_agent_metrics(metric="agent/memory_used", hours=6)
        self.assertEqual(self.ad.last_query["filter_str"], 'metric.type = "chronicle.googleapis.com/agent/memory_used"')


class DataTableLineage(unittest.TestCase):
    def test_yara_l_column_references_and_id_dedup(self) -> None:
        ad = MagicMock()
        rules = [SimpleNamespace(name="x/rules/ru_1", display_name="rule one",
                                 raw={"text": 'events: $e.principal.ip = %asset_criticality.ip and "%E2%80%99"'}),
                 SimpleNamespace(name="x/rules/ru_2", display_name="rule two",
                                 raw={"text": "$x in %old_style% and %asset_criticality.host"})]
        wf = AuditDataTableHealthWorkflow(ad)
        from secops_engine_sdk.engine.workflows import data_table_health as mod
        with unittest.mock.patch.object(mod.ListRulesWorkflow, "execute", return_value=SimpleNamespace(rules=rules)) as ex:
            lineage, ok, err = wf._build_rule_lineage_index()
        self.assertEqual(ex.call_args.kwargs, {"page_size": 200, "all_pages": True, "view": "FULL"})
        self.assertEqual((ok, lineage["asset_criticality"], lineage["old_style"]), (True, {"ru_1", "ru_2"}, {"ru_2"}))
        self.assertEqual(_rule_id("projects/p/rules/ru_1@v_1_2"), "ru_1")


class RuleHealthCharts(unittest.TestCase):
    def test_missing_charts_are_reported(self) -> None:
        from secops_engine_sdk.engine.workflows import rule_health as mod
        dash = SimpleNamespace(charts=[SimpleNamespace(display_name="Average risk score", query_name="q1", raw={})])
        wf = mod.AuditRuleHealthWorkflow(MagicMock())
        errors = []
        with unittest.mock.patch.object(mod.GetDashboardDetailWorkflow, "execute", return_value=dash), \
                unittest.mock.patch.object(mod.ExecuteDashboardQueryWorkflow, "execute", return_value=SimpleNamespace(rows=[])):
            wf._collect_rule_dashboard_telemetry(errors)
        self.assertTrue(any("Least 10 active rules" in e and "SILENT_DECAY" in e for e in errors))
        self.assertTrue(any("latency chart" in e and "HIGH_LATENCY" in e for e in errors))


class Catalogue(unittest.TestCase):
    def test_tenant_get_description_no_longer_claims_identity_providers(self) -> None:
        desc = _engine().registry.get("siem.tenant.get").description
        self.assertNotIn("workforce pool providers", desc)
        self.assertIn("does not include identity providers", desc)


if __name__ == "__main__":
    unittest.main()
