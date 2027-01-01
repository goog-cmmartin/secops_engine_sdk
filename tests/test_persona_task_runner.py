"""Offline tests for scripts/run_persona_task.py evaluators.

Each evaluator gets an engine stub that returns real SDK domain objects, so a
field-name mismatch between the runner and the domain model fails here instead
of producing a silent default verdict.
"""

import unittest
from datetime import datetime, timezone
from types import SimpleNamespace

from scripts import run_persona_task as runner
from secops_engine_sdk.engine.domain import (
    CasePriority,
    CaseSearchBatch,
    CaseSearchResultItem,
    CuratedDetectionHealthReport,
    DashboardHealthFinding,
    DashboardHealthReport,
    DashboardHealthStatus,
    DataAccessScopeBatch,
    FeedHealthFinding,
    FeedHealthReport,
    FeedHealthStatus,
    RuleHealthFinding,
    RuleHealthReport,
    RuleHealthStatus,
)

NOW = datetime(2027, 1, 1, tzinfo=timezone.utc)


def _engine(**methods):
    return SimpleNamespace(**{name: (lambda *a, _v=value, **k: _v) for name, value in methods.items()})


def _case(cid, priority=CasePriority.CRITICAL, closed=False, assignee="@Tier1"):
    return CaseSearchResultItem(case_id=cid, title=f"case {cid}", create_time=NOW, priority=priority,
                                stage="Triage", is_closed=closed, user_assigned=assignee)


def _feed(fid, status):
    return FeedHealthFinding(feed_id=fid, feed_name=f"feed {fid}", source_type="API", log_type="X", status=status)


def _curated(total, deployed):
    return CuratedDetectionHealthReport(
        evaluation_period={}, summary={"total_rulesets": total, "total_rulesets_deployed": deployed},
        tenant_quotas={}, health_findings=[], top_firing_rulesets=[], newest_rules=[], oldest_rules=[],
        category_coverage=[], log_source_coverage=[], ruleset_audits=[])


class Tier1Triage(unittest.TestCase):
    def test_open_cases_require_action(self) -> None:
        batch = CaseSearchBatch(results=[_case("1"), _case("2", closed=True), _case("3", assignee="")],
                                total_count=3, page_size=50, page_number=0)
        res = runner.evaluate_tier1_triage(_engine(search_cases=batch), {})
        self.assertEqual(res.verdict, runner.ACTION_REQUIRED)
        self.assertEqual((res.telemetry["open_high_priority"], res.telemetry["open_unassigned"]), (2, 1))

    def test_empty_queue_is_healthy(self) -> None:
        batch = CaseSearchBatch(results=[], total_count=0, page_size=50, page_number=0)
        self.assertEqual(runner.evaluate_tier1_triage(_engine(search_cases=batch), {}).verdict, runner.HEALTHY)


class FeedHealth(unittest.TestCase):
    def test_failed_feed_is_critical(self) -> None:
        rep = FeedHealthReport(findings=[_feed("a", FeedHealthStatus.FAILED), _feed("b", FeedHealthStatus.HEALTHY)],
                               healthy_count=1, total_feeds_audited=2, health_hub_available=True)
        res = runner.evaluate_feed_health(_engine(audit_feed_health=rep), {"max_unhealthy_feeds": 0})
        self.assertEqual((res.verdict, res.telemetry["failed_or_silent"]), (runner.CRITICAL, 1))

    def test_missing_health_hub_is_not_healthy(self) -> None:
        rep = FeedHealthReport(findings=[_feed("a", FeedHealthStatus.HEALTHY)], healthy_count=1,
                               total_feeds_audited=1, health_hub_available=False)
        self.assertEqual(runner.evaluate_feed_health(_engine(audit_feed_health=rep), {}).verdict, runner.WARNING)


class RuleHealth(unittest.TestCase):
    def _rules(self, *statuses):
        return RuleHealthReport(findings=[RuleHealthFinding(rule_id=f"ru_{i}", display_name=f"r{i}", status=s)
                                          for i, s in enumerate(statuses)], total_rules_audited=len(statuses))

    def test_low_curated_enablement_warns(self) -> None:
        eng = _engine(audit_rule_health=self._rules(RuleHealthStatus.HEALTHY), audit_curated_detections_health=_curated(10, 3))
        res = runner.evaluate_rule_health(eng, {"min_curated_enabled_pct": 60.0})
        self.assertEqual((res.verdict, res.telemetry["curated_enabled_pct"]), (runner.WARNING, 30.0))

    def test_no_curated_rulesets_is_not_reported_as_100_pct(self) -> None:
        eng = _engine(audit_rule_health=self._rules(), audit_curated_detections_health=_curated(0, 0))
        res = runner.evaluate_rule_health(eng, {})
        self.assertEqual((res.verdict, res.telemetry["curated_enabled_pct"]), (runner.WARNING, None))

    def test_execution_error_is_critical(self) -> None:
        eng = _engine(audit_rule_health=self._rules(RuleHealthStatus.EXECUTION_ERROR),
                      audit_curated_detections_health=_curated(10, 9))
        self.assertEqual(runner.evaluate_rule_health(eng, {}).verdict, runner.CRITICAL)


class DashboardAndIdentity(unittest.TestCase):
    def test_broken_query_warns(self) -> None:
        finding = DashboardHealthFinding(dashboard_id="d1", display_name="Ops", dashboard_type="CUSTOM",
                                         create_user_id="", update_user_id="", create_time=None, update_time=None,
                                         charts_count=3, broken_queries_count=1,
                                         status=DashboardHealthStatus.BROKEN_QUERY, details="bad field")
        rep = DashboardHealthReport(total_dashboards_audited=1, healthy_count=0, recently_created_count=0,
                                    recently_modified_count=0, broken_query_count=1, empty_dashboard_count=0,
                                    stale_count=0, custom_count=1, curated_count=0, findings=[finding])
        self.assertEqual(runner.evaluate_dashboard_health(_engine(audit_dashboard_health=rep), {}).verdict, runner.WARNING)

    def test_identity_is_report_only(self) -> None:
        res = runner.evaluate_identity_access(_engine(search_data_access_scopes=DataAccessScopeBatch(scopes=[], total_count=0)), {})
        self.assertEqual((res.verdict, res.telemetry["data_access_scopes_count"]), (runner.INFO, 0))


class Dispatch(unittest.TestCase):
    def test_every_evaluator_maps_to_a_knowledge_task(self) -> None:
        for task_id in runner.EVALUATORS:
            self.assertIsNotNone(runner.find_task_file(task_id), task_id)


if __name__ == "__main__":
    unittest.main()
