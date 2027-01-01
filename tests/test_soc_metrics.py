"""Offline tests for soc.metrics, using row shapes seen live on gus-sdl (2027-01-01)."""

import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

from secops_engine_sdk.adapters._transport import SecOpsApiError
from secops_engine_sdk.engine.domain.soc_metrics import MttxDefinitions
from secops_engine_sdk.engine.workflows.dashboards import GetDashboardDetailWorkflow
from secops_engine_sdk.engine.workflows.soc_metrics import (
    BIG,
    ROW_LIMIT,
    SocMetricsWorkflow,
    merge_history,
    norm_tag,
    outcome_of,
    stat,
)

NOW = datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc)
T0 = int(NOW.timestamp()) - 86400  # a day before "now"
STAGES = {"caseStageDefinitions": [{"displayName": n} for n in
                                   ("Triage", "Analysis", "Contain", "Eradicate", "Recover", "Review", "Close")]}
TAGS = {"caseTagDefinitions": [{"displayName": n} for n in
                               ("True Positive", "True Positive \u2014 Benign", "False Positive", "gemini")]}


def _hist(cid, created=T0, fa=(), contained=BIG, resolved=BIG, assign=BIG, close=0, reopens=0, sla=0):
    return {"case_id": cid, "created": created, "first_action_times": list(fa) + [0], "contained": contained,
            "resolved": resolved, "first_assign": assign, "last_close": close, "reopens": reopens,
            "sla_breaches": sla}


def _case(cid, first_event=T0 - 3600, first_ingest=T0 - 3000, env="Cymbal Bank", prio="PRIORITY_HIGH",
          status="CLOSED", tags=(), reason="MALICIOUS", root="Other", action="MANUALLY", rules=("Rule A",)):
    return {"case_id": cid, "created": T0, "first_event": first_event, "first_ingest": first_ingest,
            "environment": [env], "priority": [prio], "status": [status], "tags": list(tags), "reason": [reason],
            "root_cause": [root], "closed_action": [action], "rules": list(rules)}


def _wf(history, cases, open_cases=None, stages=STAGES, tags=TAGS, sla=None):
    ad = MagicMock()
    ad.list_case_stage_definitions.return_value = stages
    ad.list_case_tag_definitions.return_value = tags
    ad.list_sla_definitions.return_value = sla if sla is not None else {"slaDefinitions": []}

    def run(query_text, start_time, end_time):
        rows = history if query_text.startswith("$case_id = case_history") else cases
        return SimpleNamespace(rows=rows)
    ad.execute_dashboard_query.side_effect = run
    lister = (lambda: open_cases) if open_cases is not None else None
    return SocMetricsWorkflow(ad, list_open_cases=lister, now=lambda: NOW), ad


class Definitions(unittest.TestCase):
    def test_overrides_validated(self) -> None:
        d = MttxDefinitions.from_value({"contained_stages": ["Contain"]})
        self.assertEqual((d.contained_stages, d.resolved_stages), (["Contain"], ["Closed", "Close"]))
        with self.assertRaisesRegex(ValueError, "Unknown definition keys"):
            MttxDefinitions.from_value({"contain": ["x"]})
        with self.assertRaisesRegex(ValueError, "Outcomes must be one of"):
            MttxDefinitions.from_value({"outcome_tags": {"TP": "GOOD"}})

    def test_tag_matching_ignores_case_spacing_and_dash_style(self) -> None:
        self.assertEqual(norm_tag("True Positive \u2014 Benign"), norm_tag("true positive-benign"))
        d = MttxDefinitions()
        self.assertEqual(outcome_of(["TRUE POSITIVE \u2013 BENIGN"], "", d), "BENIGN")
        self.assertEqual(outcome_of(["False Positive", "True Positive"], "", d), "TRUE_POSITIVE")  # precedence
        self.assertIsNone(outcome_of(["gemini"], "MALICIOUS", d))
        d2 = MttxDefinitions.from_value({"outcome_from_closure": {"NOT_MALICIOUS": "FALSE_POSITIVE"}})
        self.assertEqual(outcome_of([], "NOT_MALICIOUS", d2), "FALSE_POSITIVE")


class Queries(unittest.TestCase):
    def test_history_query_uses_tenant_stages_and_escapes(self) -> None:
        d = MttxDefinitions.from_value({"first_action_activities": ["STAGE_CHANGE", "ASSIGNEE_CHANGE"]})
        q = SocMetricsWorkflow.history_query(d, ["Contain"], ['Close "x"'])
        self.assertIn('case_history.case_activity = "STAGE_CHANGE" or case_history.case_activity = "ASSIGNEE_CHANGE"', q)
        self.assertIn('case_history.stage = "Contain"', q)
        self.assertIn('case_history.stage = "Close \\"x\\""', q)
        self.assertIn(f"limit:\n    {ROW_LIMIT}", q)
        q2 = SocMetricsWorkflow.history_query(MttxDefinitions.from_value({"resolved_on_close": False}), [], [])
        self.assertNotIn("$contained", q2)
        self.assertNotIn("$resolved", q2)

    def test_windows_are_seven_day_chunks_and_merged(self) -> None:
        wf, ad = _wf([_hist("1", fa=[T0 + 60])], [_case("1")])
        wf.execute(days=30)
        calls = ad.execute_dashboard_query.call_args_list
        self.assertEqual(len(calls), 10)  # 5 chunks x 2 queries
        acc = {}
        merge_history(acc, _hist("9", created=T0, fa=[T0 + 5], close=T0 + 10))
        merge_history(acc, _hist("9", created=BIG, fa=[T0 + 50], resolved=T0 + 90, close=T0 + 100, reopens=1))
        self.assertEqual((acc["9"]["created"], acc["9"]["resolved"], acc["9"]["last_close"], acc["9"]["reopens"]),
                         (T0, T0 + 90, T0 + 100, 1))
        self.assertEqual(acc["9"]["first_action_times"], {T0 + 5, T0 + 50})


class Kpis(unittest.TestCase):
    def test_definitions_from_the_blog(self) -> None:
        history = [_hist("1", fa=[T0 - 5, T0 + 120, T0 + 600], contained=T0 + 900, resolved=T0 + 3720,
                         assign=T0 + 30, close=T0 + 4000)]
        m = _wf(history, [_case("1", tags=["True Positive"])])[0].execute(days=7, include_cases=True)
        c = m.case_metrics[0]
        self.assertEqual((c.mtta, c.mttc, c.mttr, c.mttd, c.ingest_latency), (120, 780, 3600, 3600, 600))
        self.assertEqual(c.outcome, "TRUE_POSITIVE")
        self.assertEqual(m.google_reference["mtta"].median_s, 30.0)
        self.assertEqual(m.google_reference["mttr"].median_s, 4000.0)
        self.assertIn("first STAGE_CHANGE", m.kpis["mtta"].definition)
        self.assertIn("Contain", m.kpis["mttc"].definition)

    def test_median_p90_mean_and_completion(self) -> None:
        self.assertEqual((stat("X", "d", [], 3).median_s, stat("X", "d", [], 3).completion_rate), (None, 0.0))
        s = stat("X", "d", [float(v) for v in range(1, 11)] + [1000.0], 20)
        self.assertEqual((s.median_s, s.p90_s, s.count, s.completion_rate), (6.0, 10.0, 11, 0.55))
        self.assertAlmostEqual(s.mean_s, 95.9, places=1)

    def test_cohort_is_cases_created_in_window(self) -> None:
        old = int(NOW.timestamp()) - 40 * 86400
        history = [_hist("1", fa=[T0 + 60]), _hist("2", created=old, fa=[old + 60]), _hist("3", created=BIG)]
        m = _wf(history, [_case("1"), _case("2")])[0].execute(days=7)
        self.assertEqual(m.cases, 1)

    def test_filters_outcomes_and_rule_signal(self) -> None:
        history = [_hist(str(i), fa=[T0 + 60], resolved=T0 + 120) for i in range(1, 5)]
        cases = [_case("1", tags=["True Positive"], rules=["Rule A"]),
                 _case("2", tags=["False Positive"], rules=["Rule A"], env="Demoverse"),
                 _case("3", tags=["True Positive - Benign"], rules=["Rule B"], prio="PRIORITY_LOW"),
                 _case("4", rules=["Rule B"], action="AUTOMATIC")]
        wf, _ = _wf(history, cases)
        m = wf.execute(days=7)
        self.assertEqual(m.by_outcome, {"TRUE_POSITIVE": 1, "FALSE_POSITIVE": 1, "BENIGN": 1, "UNKNOWN": 1})
        a = next(r for r in m.rule_signal if r.rule == "Rule A")
        self.assertEqual((a.cases, a.true_positive, a.false_positive, a.signal_ratio), (2, 1, 1, 0.5))
        self.assertEqual(m.automation, {"automatic": 1, "manual": 3, "automation_rate": 0.25})
        self.assertEqual(wf.execute(days=7, environments=["demoverse"]).cases, 1)
        self.assertEqual(wf.execute(days=7, priorities=["low"]).cases, 1)
        self.assertEqual(wf.execute(days=7, outcomes=["true_positive", "benign"]).cases, 2)
        self.assertEqual(wf.execute(days=7, rules=["rule b"]).cases, 2)
        with self.assertRaisesRegex(ValueError, "outcomes must be among"):
            wf.execute(days=7, outcomes=["GOOD"])


class Validation(unittest.TestCase):
    def test_gus_sdl_stages_resolve_through_synonyms_and_missing_tags_warn(self) -> None:
        tags = {"caseTagDefinitions": [{"displayName": "Triage Agent:TRUE_POSITIVE"}, {"displayName": "gemini"}]}
        m = _wf([_hist("1", fa=[T0 + 60])], [_case("1")], tags=tags)[0].execute(days=7)
        self.assertEqual((m.validation["contained_stages_used"], m.validation["resolved_stages_used"]),
                         (["Contain"], ["Close"]))
        self.assertTrue(any("candidates: ['Triage Agent:TRUE_POSITIVE']" in w for w in m.warnings))
        self.assertTrue(any("MTTC is empty" in w for w in m.warnings))

    def test_missing_containment_stage_skips_mttc_and_lists_tenant_stages(self) -> None:
        stages = {"caseStageDefinitions": [{"displayName": "Triage"}, {"displayName": "Closed"}]}
        wf, ad = _wf([_hist("1", fa=[T0 + 60])], [_case("1")], stages=stages)
        m = wf.execute(days=7)
        self.assertEqual(m.kpis["mttc"].skipped, "No containment stage in this tenant matches the definitions.")
        self.assertTrue(any("No containment stage found" in w and "Triage, Closed" in w for w in m.warnings))
        self.assertNotIn("$contained", ad.execute_dashboard_query.call_args_list[0].kwargs["query_text"])

    def test_row_cap_sla_other_and_workload_warnings(self) -> None:
        history = [_hist(str(i), fa=[T0 + 60]) for i in range(ROW_LIMIT)]
        batch = SimpleNamespace(cases=[SimpleNamespace(assignee="@Tier1"), SimpleNamespace(assignee=None)],
                                total_count=5)
        m = _wf(history, [_case("0")], open_cases=batch)[0].execute(days=7)
        self.assertTrue(any("returned 10000 rows" in w for w in m.warnings))
        self.assertEqual(m.sla["note"], "No SLA definitions: zero breaches does not mean SLAs are met.")
        self.assertEqual(m.workload, [{"assignee": "@Tier1", "open_cases": 1}, {"assignee": "unassigned", "open_cases": 1}])
        self.assertTrue(any("cover 2 of 5 open cases" in w for w in m.warnings))
        self.assertTrue(any("root cause 'Other'" in w for w in m.warnings))

    def test_bad_days(self) -> None:
        with self.assertRaises(ValueError):
            _wf([], [])[0].execute(days=91)


class DashboardTitle(unittest.TestCase):
    def test_title_with_punctuation_is_not_sent_as_an_id(self) -> None:
        ad = MagicMock()
        ad.get_native_dashboard.side_effect = lambda i: {"name": f"x/nativeDashboards/{i}", "displayName": "Case & Incident Analytics (SOAR) ", "definition": {}}
        wf = GetDashboardDetailWorkflow(ad)
        from secops_engine_sdk.engine.workflows import dashboards as mod
        summary = SimpleNamespace(id="f3586dac-c82f-43de-ae1b-14a749c80820", display_name="Case & Incident Analytics (SOAR) ")
        with unittest.mock.patch.object(mod.SearchDashboardsWorkflow, "execute", return_value=SimpleNamespace(dashboards=[summary])):
            wf.execute("Case & Incident Analytics (SOAR)", include_queries=False)
        ad.get_native_dashboard.assert_called_once_with("f3586dac-c82f-43de-ae1b-14a749c80820")

    def test_id_lookup_falls_back_on_400(self) -> None:
        ad = MagicMock()
        ad.get_native_dashboard.side_effect = [SecOpsApiError(400, "not RFC 3986"),
                                               {"name": "x/nativeDashboards/abc", "displayName": "abc", "definition": {}}]
        from secops_engine_sdk.engine.workflows import dashboards as mod
        with unittest.mock.patch.object(mod.SearchDashboardsWorkflow, "execute",
                                        return_value=SimpleNamespace(dashboards=[SimpleNamespace(id="abc", display_name="My_Board")])):
            GetDashboardDetailWorkflow(ad).execute("My_Board", include_queries=False)
        self.assertEqual(ad.get_native_dashboard.call_count, 2)


if __name__ == "__main__":
    unittest.main()
