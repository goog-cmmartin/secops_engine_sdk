"""Offline unit tests for Layer 5 (Runbooks) and Layer 6 (Clients: CLI)."""

from argparse import Namespace
import io
from contextlib import redirect_stdout
import sys
import types
import unittest

from secops_engine_sdk.clients.cli.commands.data_tables import run_data_table_cli
from secops_engine_sdk.clients.cli.commands.detections import run_rule_cli
from secops_engine_sdk.engine.domain import (
    CasePriority,
    CaseSearchBatch,
    CaseSearchResultItem,
    CompletenessState,
    CuratedDetectionMetrics,
    CuratedRuleSetDeployment,
    CuratedRuleSetSummary,
    DashboardSummary,
    DataTable,
    DataTableColumnInfo,
    EventInvestigation,
    FeedBatch,
    FeedSummary,
    IntegrationBatch,
    IntegrationSummary,
    IntegrationType,
    JobBatch,
    JobSummary,
    LifecycleState,
    ParserBatch,
    ParserSummary,
    PlaybookSummary,
    PlaybookType,
    RuleDetail,
    RuleExecutionErrorListResult,
    RuleRevisionListResult,
    SearchRequest,
    SearchSession,
    TenantRuleMetrics,
)
from secops_engine_sdk.runbooks.operations.curated_detections_health import (
    generate_curated_detections_health_report,
    print_curated_detections_health_console,
)
from secops_engine_sdk.runbooks.operations.data_table_inventory import (
    print_data_table_inventory_console,
)
from secops_engine_sdk.runbooks.operations.yara_l_rules_audit import (
    generate_yara_l_rules_audit_report,
    print_yara_l_rules_audit_console,
)


class _StubCuratedDetectionsAdapter:
    """Stub adapter for testing curated_detections_health error visibility and counts."""

    def list_curated_ruleset_categories(self):
        return {
            "curatedRuleSetCategories": [
                {"name": "curatedRuleSetCategories/cat-1", "displayName": "Cloud"}
            ]
        }

    def list_curated_rulesets(self, page_size=1000):
        return {
            "curatedRuleSets": [
                {
                    "name": "curatedRuleSetCategories/cat-1/curatedRuleSets/rs-1",
                    "displayName": "Cloud Threats",
                },
                {
                    "name": "curatedRuleSetCategories/cat-1/curatedRuleSets/rs-2",
                    "displayName": "Endpoint Threats",
                },
            ]
        }

    def list_curated_rules(self, page_size=1000):
        return {
            "curatedRules": [
                {
                    "name": "curatedRules/ur_1",
                    "displayName": "Rule 1",
                    "curatedRuleSet": "curatedRuleSetCategories/cat-1/curatedRuleSets/rs-1",
                    "severity": {"displayName": "HIGH"},
                    "precision": "PRECISE",
                    "createTime": "2026-01-01T00:00:00Z",
                    "updateTime": "2026-01-02T00:00:00Z",
                }
            ]
        }

    def get_curated_ruleset_deployments(self, rs_name: str):
        if rs_name.endswith("rs-2"):
            raise RuntimeError("HTTP 503 Service Unavailable")
        return {
            "curatedRuleSetDeployments": [
                {
                    "name": f"{rs_name}/curatedRuleSetDeployments/precise",
                    "enabled": False,
                    "alerting": False,
                },
                {
                    "name": f"{rs_name}/curatedRuleSetDeployments/broad",
                    "enabled": True,
                    "alerting": True,
                },
            ]
        }


class _StubCuratedDetectionsEngine:
    """Stub engine wrapping _StubCuratedDetectionsAdapter."""

    def __init__(self):
        self.adapter = _StubCuratedDetectionsAdapter()

    def get_curated_detection_metrics(self, start_time: str, end_time: str):
        return CuratedDetectionMetrics(
            tenant_metrics=TenantRuleMetrics(quota_limit=1000, quota_usage=100),
            top_firing_rulesets=[],
            time_interval={"start_time": start_time, "end_time": end_time},
        )


class _StubYaraLRulesEngine:
    """Stub engine for testing yara_l_rules_audit deployment failure handling."""

    def list_rules(self, page_size=100, filter_expr=None, view="FULL"):
        class _Batch:
            rules = [
                RuleDetail(
                    name="rules/ru_ok",
                    display_name="Healthy Rule",
                    text="rule ok {}",
                    author=None,
                    severity=None,
                    rule_type=None,
                    compilation_state="SUCCEEDED",
                ),
                RuleDetail(
                    name="rules/ru_dep_err",
                    display_name="Broken Deployment Rule",
                    text="rule dep_err {}",
                    author=None,
                    severity=None,
                    rule_type=None,
                    compilation_state="SUCCEEDED",
                ),
            ]
        return _Batch()

    def get_rule_deployment(self, rule_id: str):
        if rule_id == "ru_dep_err":
            raise RuntimeError("403 Permission Denied on deployment endpoint")

        class _Dep:
            enabled = True
            alerting = True
            archived = False
            execution_state = "RUNNING"
            run_frequency = "LIVE"
            last_alert_status_change_time = None
        return _Dep()

    def list_rule_execution_errors(self, rule_id: str, start_time: str, end_time: str, page_size: int = 20):
        return RuleExecutionErrorListResult(errors=[])

    def list_rule_errors(self, page_size: int = 100):
        return RuleExecutionErrorListResult(errors=[])


class TestRunbooksUnit(unittest.TestCase):
    """Tests for Layer 5 runbooks error visibility, counting, and None-safe formatting."""

    def test_curated_detections_health_preserves_deployment_errors_and_distinct_counts(self):
        engine = _StubCuratedDetectionsEngine()
        report = generate_curated_detections_health_report(
            engine=engine,
            days=7,
            scan_deployments=True,
        )
        summary = report.summary
        self.assertEqual(summary["total_rulesets"], 2)
        # rs-1 has 2 findings (BROAD_ALERTING_ENABLED + BROAD_ENABLED_PRECISE_DISABLED),
        # rs-2 has 1 DEPLOYMENT_FETCH_FAILED finding.
        # Both rs-1 and rs-2 are unhealthy, so healthy_rulesets_count must be 0 (not negative).
        self.assertEqual(summary["healthy_rulesets_count"], 0)
        finding_codes = [f["code"] for f in report.health_findings]
        self.assertIn("DEPLOYMENT_FETCH_FAILED", finding_codes)
        self.assertIn("BROAD_ALERTING_ENABLED", finding_codes)
        self.assertIn("BROAD_ENABLED_PRECISE_DISABLED", finding_codes)

        buf = io.StringIO()
        with redirect_stdout(buf):
            print_curated_detections_health_console(report)
        output = buf.getvalue()
        self.assertNotIn("[None]", output)
        self.assertIn("DEPLOYMENT_FETCH_FAILED", output)

    def test_yara_l_rules_audit_preserves_deployment_errors_and_formats_none_fields(self):
        engine = _StubYaraLRulesEngine()
        report = generate_yara_l_rules_audit_report(engine=engine, page_size=10)
        summary = report["summary"]
        self.assertEqual(summary["total_rules"], 2)
        self.assertEqual(summary["enabled_rules"], 1)
        self.assertEqual(summary["disabled_rules"], 0)
        self.assertEqual(summary["rules_with_errors"], 1)
        self.assertEqual(summary["healthy_rules"], 1)

        rules_by_id = {r["rule_id"]: r for r in report["rules"]}
        self.assertEqual(rules_by_id["ru_dep_err"]["health_status"], "ERROR")
        self.assertIn("403 Permission Denied", rules_by_id["ru_dep_err"]["deployment_error"])

        buf = io.StringIO()
        with redirect_stdout(buf):
            print_yara_l_rules_audit_console(report)
        output = buf.getvalue()
        self.assertIn("Broken Deployment Rule", output)
        self.assertIn("Deployment Error:", output)

    def test_data_table_inventory_console_handles_none_column_fields(self):
        report = {
            "generated_at": "2026-10-04T00:00:00Z",
            "total_tables": 1,
            "data_tables": [
                {
                    "table_id": "dt_1",
                    "display_name": "Nullable Schema Table",
                    "description": None,
                    "resource_name": "dataTables/dt_1",
                    "create_time": None,
                    "update_time": None,
                    "row_time_to_live": None,
                    "scope_info": None,
                    "column_count": 1,
                    "key_columns": [],
                    "columns": [
                        {
                            "column_index": 0,
                            "column_name": None,
                            "data_type": None,
                            "is_key_column": False,
                            "repeated_values": False,
                        }
                    ],
                    "sample_row_count": 0,
                    "sample_rows": [],
                }
            ],
        }
        buf = io.StringIO()
        with redirect_stdout(buf):
            print_data_table_inventory_console(report)
        self.assertIn("Nullable Schema Table", buf.getvalue())


class TestClientsUnit(unittest.TestCase):
    """Tests for Layer 6 CLI None-safe formatting."""

    def test_cli_data_table_and_rule_formatting_handles_none_fields(self):
        import secops_engine_sdk.clients.cli._common as cli_mod

        class _StubCliEngine:
            def get_data_table(self, table_name):
                return DataTable(
                    name=f"dataTables/{table_name}",
                    id=table_name,
                    display_name=table_name,
                    column_info=[
                        DataTableColumnInfo(
                            column_index=0,
                            original_column="",
                            column_type=None,
                            key_column=True,
                        )
                    ],
                )

            def list_rules(self, page_size=50, filter_expr=None, view="FULL"):
                class _Batch:
                    rules = [
                        RuleDetail(
                            name="rules/ru_1",
                            display_name="Rule With None Fields",
                            text="rule r {}",
                            severity=None,
                            rule_type=None,
                            run_frequency=None,
                        )
                    ]
                return _Batch()

            def list_rule_revisions(self, rule_id, page_size=20):
                return RuleRevisionListResult(
                    rule_id=rule_id,
                    revisions=[
                        RuleDetail(
                            name=f"rules/{rule_id}",
                            display_name="Rev 1",
                            text="rule r {}",
                            revision_id="rev_1",
                            compilation_state=None,
                            revision_create_time=None,
                            author=None,
                        )
                    ],
                )

        orig_engine = cli_mod.SecOpsEngine
        cli_mod.SecOpsEngine = _StubCliEngine
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                run_data_table_cli(Namespace(dt_action="get", table="dt_test", json=False))
                run_rule_cli(Namespace(rule_action="list", limit=10, filter=None, view="FULL", json=False))
                run_rule_cli(Namespace(rule_action="revisions", rule="ru_1", limit=10, json=False))
            out = buf.getvalue()
            self.assertIn("UNKNOWN", out)
            self.assertIn("Rule With None Fields", out)
            self.assertIn("rev_1", out)
        finally:
            cli_mod.SecOpsEngine = orig_engine


if __name__ == "__main__":
    unittest.main()
