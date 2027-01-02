"""Offline tests for rule.audit_health execution causes (PAUSED, LIMITED, TIMEOUT, ERROR), from gus-sdl shapes (2027-01-01)."""

import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from secops_engine_sdk.engine.domain.rules import RuleExecutionError, RuleHealthStatus, RuleSummary
from secops_engine_sdk.engine.workflows.rule_health import AuditRuleHealthWorkflow, classify_error

NOW = datetime.now(timezone.utc)
RECENT = (NOW - timedelta(days=1)).isoformat()
OLD = (NOW - timedelta(days=60)).isoformat()
CUTOFF = (NOW - timedelta(days=7)).isoformat()
PAUSED_MSG = ("This rule is paused because it constantly consumed too many resources, please update the rule, see "
              "https://cloud.google.com/chronicle/docs/detection/yara-l-best-practices for tips for optimizing rules")
LIMITED_MSG = ("Rule is limited because of high resource usage and might be paused if it stays in the limited state. "
               "The rule is currently not paused.")
TIMEOUT_MSG = "query took too long to execute, see https://cloud.google.com/chronicle/docs/detection/yara-l-best-practices"


def _err(msg, when):
    return RuleExecutionError(error_code=9, error_message=msg, end_time=when, rule_resource_name="x/rules/ru_a@v_1")


def _eval(errors, state="DEFAULT", cutoff=CUTOFF):
    wf = AuditRuleHealthWorkflow(adapter=None)
    rule = RuleSummary(name="x/rules/ru_a", display_name="rule a")
    dep = SimpleNamespace(enabled=True, alerting=True, run_frequency="LIVE", execution_state=state)
    errors = sorted(errors, key=lambda e: e.end_time, reverse=True)
    return wf._evaluate_rule(rule=rule, errors_by_rule={"ru_a": errors}, telemetry={}, latency_threshold_min=30.0,
                             deployment=dep, detection_counts={}, recent_cutoff=cutoff)


class Classify(unittest.TestCase):
    def test_platform_messages(self) -> None:
        self.assertEqual(classify_error(PAUSED_MSG), "PAUSED")
        self.assertEqual(classify_error(LIMITED_MSG), "LIMITED")
        self.assertEqual(classify_error(TIMEOUT_MSG), "TIMEOUT")
        self.assertEqual(classify_error("error processing rule"), "ERROR")
        self.assertEqual(classify_error(None), "ERROR")


class Evaluate(unittest.TestCase):
    def test_deployment_paused_wins_and_uses_newest_non_empty_message(self) -> None:
        f = _eval([_err("", RECENT), _err(PAUSED_MSG, RECENT), _err(LIMITED_MSG, OLD)], state="PAUSED")
        self.assertEqual((f.status, f.execution_issue, f.execution_state), (RuleHealthStatus.EXECUTION_ERROR, "PAUSED", "PAUSED"))
        self.assertIn("produces no detections", f.details)
        self.assertIn(PAUSED_MSG[:40], f.details)
        self.assertIn("silent detection gap", f.remediation_steps[0])
        self.assertTrue(any("rule.retrohunt.run" in s for s in f.remediation_steps))
        self.assertEqual((f.recent_error_count, f.execution_error_count), (2, 3))

    def test_deployment_limited_without_recent_errors(self) -> None:
        f = _eval([], state="LIMITED")
        self.assertEqual(f.execution_issue, "LIMITED")

    def test_old_errors_only_is_not_failing_but_noted(self) -> None:
        f = _eval([_err(LIMITED_MSG, OLD)] * 7)
        self.assertEqual((f.status, f.execution_issue), (RuleHealthStatus.HEALTHY, None))
        self.assertIn("7 older execution error(s) on record", f.details)
        self.assertIn("current execution state is DEFAULT", f.details)

    def test_recent_errors_classified_by_message(self) -> None:
        self.assertEqual(_eval([_err(TIMEOUT_MSG, RECENT)]).execution_issue, "TIMEOUT")
        self.assertEqual(_eval([_err("error processing rule", RECENT)]).execution_issue, "ERROR")
        # An old "paused" message on a rule whose deployment is DEFAULT again means throttling history.
        self.assertEqual(_eval([_err(PAUSED_MSG, RECENT)]).execution_issue, "LIMITED")

    def test_unknown_age_and_nanosecond_timestamps(self) -> None:
        self.assertEqual(_eval([_err(LIMITED_MSG, "")]).execution_issue, "LIMITED")  # unknown age counts
        old_ns = (NOW - timedelta(days=60)).strftime("%Y-%m-%dT%H:%M:%S.123456789Z")
        self.assertIsNone(_eval([_err(LIMITED_MSG, old_ns)]).execution_issue)

    def test_no_cutoff_restores_any_error_counts(self) -> None:
        f = _eval([_err(LIMITED_MSG, OLD)], cutoff=None)
        self.assertEqual((f.status, f.execution_issue), (RuleHealthStatus.EXECUTION_ERROR, "LIMITED"))


if __name__ == "__main__":
    unittest.main()
