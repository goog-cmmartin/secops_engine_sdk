"""Offline tests for the weekly SOC report runbook, soc.metrics end_time, and data table bulk calls."""

import os
import tempfile
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest import mock

from secops_engine_sdk.adapters._transport import SecOpsApiError
from secops_engine_sdk.engine.domain.data_tables import DataTable, DataTableColumnInfo, DataTableRow
from secops_engine_sdk.engine.domain.soc_metrics import KpiStat, SocMetrics
from secops_engine_sdk.engine.workflows.soc_metrics import parse_end_time
from secops_engine_sdk.runbooks.operations import weekly_soc_report as w

NOW = datetime(2027, 1, 2, 8, 0, tzinfo=timezone.utc)  # a Saturday


def _metrics(cases=10, median=600.0, start="2026-12-21T00:00:00Z", end="2026-12-28T00:00:00Z"):
    k = {n: KpiStat(name=n.upper(), definition=f"{n} def", count=cases, eligible=cases, completion_rate=1.0,
                    median_s=median, p90_s=median * 2, mean_s=median) for n in w.KPIS}
    k["mttc"] = KpiStat(name="MTTC", definition="mttc def", eligible=cases, completion_rate=0.0)
    crit = {n: KpiStat(name=n.upper(), definition="", count=3, eligible=3, median_s=60.0) for n in w.KPIS}
    return SocMetrics(window_days=7, start_time=start, end_time=end, observed_until="2027-01-02T08:00:00Z",
                      cases=cases, kpis=k, by_priority={"PRIORITY_CRITICAL": crit},
                      by_outcome={"TRUE_POSITIVE": 6, "UNKNOWN": 4},
                      volume={"created": cases, "closed": 7, "still_open": 3, "reopened": 0},
                      automation={"automatic": 2, "manual": 5, "automation_rate": 0.286},
                      sla={"breaches": 0, "cases_breached": 0}, warnings=["w1"])


class FakeEngine:
    def __init__(self):
        self.adapter = SimpleNamespace(customer_id="tenant-guid")
        self.calls = []
        self.tables = {}
        self.rows = {}

    def get_soc_metrics(self, **kw):
        self.calls.append(kw)
        return _metrics(median=600.0 if kw["end_time"] == "2026-12-28T00:00:00Z" else 1200.0)

    def get_data_table(self, name):
        if name not in self.tables:
            raise SecOpsApiError(404, "not found")
        return self.tables[name]

    def create_data_table(self, table_id, display_name=None, description=None, column_info=None):
        cols = [DataTableColumnInfo(column_index=c["columnIndex"], original_column=c["originalColumn"],
                                    column_type=c["columnType"]) for c in column_info]
        self.tables[table_id] = DataTable(name=table_id, id=table_id, display_name=table_id, column_info=cols)
        self.rows[table_id] = []
        return self.tables[table_id]

    def list_data_table_rows(self, table, page_size=50, page_token=None):
        return SimpleNamespace(rows=list(self.rows[table]), next_page_token=None)

    def add_data_table_rows(self, table, rows):
        for r in rows:
            n = len(self.rows[table])
            self.rows[table].append(DataTableRow(name=f"{table}/dataTableRows/r{n}-{id(r)}", values=r["values"]))
        return {}

    def delete_data_table_rows(self, table, row_ids):
        self.rows[table] = [r for r in self.rows[table] if r.row_id not in set(row_ids)]
        return {"deleted": len(row_ids)}


class WeekBoundsTest(unittest.TestCase):
    def test_default_is_last_full_week(self):
        start, end = w.week_bounds(now=NOW)
        self.assertEqual((w._iso(start), w._iso(end)), ("2026-12-21T00:00:00Z", "2026-12-28T00:00:00Z"))

    def test_explicit_week_is_utc(self):
        start, end = w.week_bounds("2026-12-14", now=NOW)
        self.assertEqual((w._iso(start), w._iso(end)), ("2026-12-14T00:00:00Z", "2026-12-21T00:00:00Z"))
        # Monday 00:30 UTC: the week that just ended is the default
        start, _ = w.week_bounds(now=datetime(2026, 12, 28, 0, 30, tzinfo=timezone.utc))
        self.assertEqual(w._iso(start), "2026-12-21T00:00:00Z")

    def test_rejects_non_monday_and_unfinished_week(self):
        with self.assertRaisesRegex(ValueError, "Tuesday"):
            w.week_bounds("2026-12-22", now=NOW)
        with self.assertRaisesRegex(ValueError, "not ended"):
            w.week_bounds("2026-12-28", now=NOW)


class ParseEndTimeTest(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(parse_end_time(None, NOW), NOW)
        self.assertEqual(parse_end_time("2026-12-28T00:00:00Z", NOW), datetime(2026, 12, 28, tzinfo=timezone.utc))
        self.assertEqual(parse_end_time("2026-12-28T00:00:00", NOW).tzinfo, timezone.utc)
        with self.assertRaisesRegex(ValueError, "future"):
            parse_end_time("2027-02-01T00:00:00Z", NOW)
        with self.assertRaisesRegex(ValueError, "ISO 8601"):
            parse_end_time("last week", NOW)


class SocMetricsEndTimeTest(unittest.TestCase):
    def test_cohort_is_bounded_but_actions_count_to_now(self):
        from secops_engine_sdk.engine.workflows.soc_metrics import SocMetricsWorkflow

        adapter = mock.MagicMock()
        adapter.list_case_stage_definitions.return_value = {"caseStageDefinitions": []}
        adapter.execute_dashboard_query.return_value = SimpleNamespace(rows=[])
        wf = SocMetricsWorkflow(adapter, now=lambda: NOW)
        with mock.patch.object(wf, "_validate", return_value=([], [])):
            out = wf.execute(days=7, end_time="2026-12-28T00:00:00Z", include_workload=False)
        self.assertEqual((out.start_time, out.end_time), ("2026-12-21T00:00:00Z", "2026-12-28T00:00:00Z"))
        self.assertEqual(out.observed_until, "2027-01-02T08:00:00Z")
        windows = {(c.kwargs["start_time"], c.kwargs["end_time"]) for c in adapter.execute_dashboard_query.call_args_list}
        self.assertEqual(max(e for _, e in windows), "2027-01-02T08:00:00Z")  # queried to now
        with self.assertRaisesRegex(ValueError, "within the last 90 days"):
            wf.execute(days=7, end_time="2026-09-01T00:00:00Z")


class ReportTest(unittest.TestCase):
    def test_build_render_and_rows(self):
        eng = FakeEngine()
        rep = w.build_weekly_report(eng, targets={"mtta": {"good": 900, "ok": 3600}}, now=NOW)
        self.assertEqual([c["end_time"] for c in eng.calls], ["2026-12-28T00:00:00Z", "2026-12-21T00:00:00Z"])
        self.assertFalse(eng.calls[1]["include_workload"])
        self.assertEqual(rep.status, {"mtta": "good"})
        md = w.render_markdown(rep)
        self.assertIn("-50% (was 20m)", md)  # 600 s vs 1200 s
        self.assertIn("still open", md)
        rows = w.summary_rows(rep, "T")
        self.assertEqual([r["priority"] for r in rows], ["ALL", "PRIORITY_CRITICAL"])
        self.assertEqual(rows[0]["mttc_median_s"], "")  # not available stays empty, never 0
        self.assertEqual(rows[1]["cases"], "3")
        self.assertEqual(rows[1]["true_positive"], "")
        self.assertEqual(list(rows[0]), [c for c, _ in w.SUMMARY_COLUMNS])

    def test_targets_validated(self):
        with self.assertRaisesRegex(ValueError, "Unknown target"):
            w.build_weekly_report(FakeEngine(), targets={"mtbf": {"good": 1, "ok": 2}}, now=NOW)
        with self.assertRaisesRegex(ValueError, "must not exceed"):
            w.kpi_status(KpiStat(name="x", definition="", median_s=1.0), {"good": 10, "ok": 5})


class ExportTest(unittest.TestCase):
    def setUp(self):
        self.eng = FakeEngine()
        self.rep = w.build_weekly_report(self.eng, now=NOW)

    def test_missing_table_needs_create(self):
        with self.assertRaisesRegex(RuntimeError, "does not exist"):
            w.export_report(self.eng, self.rep, table_base="m")

    def test_create_refuse_duplicate_and_replace(self):
        done = w.export_report(self.eng, self.rep, table_base="m", create_tables=True)
        self.assertEqual(done["data_tables"][0]["rows_for_week_after"], 2)
        with self.assertRaisesRegex(RuntimeError, "already has 2 rows"):
            w.export_report(self.eng, self.rep, table_base="m")
        done = w.export_report(self.eng, self.rep, table_base="m", replace=True)
        self.assertEqual(done["data_tables"][0]["deleted"], 2)
        self.assertEqual(len(self.eng.rows["m_summary"]), 2)

    def test_column_type_mismatch_refused(self):
        self.eng.create_data_table("m_summary", column_info=w.column_info(
            [(c, "NUMBER" if c == "mtta_median_s" else t) for c, t in w.SUMMARY_COLUMNS]))
        with self.assertRaisesRegex(RuntimeError, "mtta_median_s"):
            w.export_report(self.eng, self.rep, table_base="m")

    def test_csv(self):
        with tempfile.TemporaryDirectory() as d:
            done = w.export_report(self.eng, self.rep, csv_base=os.path.join(d, "x"))
            with open(done["csv"][0], encoding="utf-8") as fh:
                self.assertTrue(fh.readline().startswith("week_start,week_end,priority,cases"))


class AdapterBulkRowsTest(unittest.TestCase):
    def _adapter(self):
        from secops_engine_sdk.adapters.areas.data_tables import DataTablesApi

        a = DataTablesApi.__new__(DataTablesApi)
        a.project_id, a.location, a.customer_id = "p", "us", "c"
        a._validate_segment = lambda v, n: v
        a._encode_segment = lambda v, n: v
        a._request = mock.MagicMock(return_value={})
        return a

    def test_bulk_create_uses_data_table_row(self):
        a = self._adapter()
        a.bulk_create_data_table_rows("t", [{"values": [1, "x"]}, ["a", "b"]])
        body = a._request.call_args.kwargs["body"]
        self.assertEqual(body["requests"][0], {"dataTableRow": {"values": ["1", "x"]}})
        self.assertEqual(body["requests"][1], {"dataTableRow": {"values": ["a", "b"]}})
        with self.assertRaisesRegex(ValueError, "Row 0"):
            a.bulk_create_data_table_rows("t", [{"col": "v"}])

    def test_bulk_delete_v1beta_names(self):
        a = self._adapter()
        a.bulk_delete_data_table_rows("t", ["r1", "projects/p/locations/us/instances/c/dataTables/t/dataTableRows/r2"])
        path = a._request.call_args.args[1]
        self.assertTrue(path.startswith("/v1beta/") and path.endswith("dataTableRows:bulkDelete"))
        self.assertEqual(a._request.call_args.kwargs["body"]["names"][0],
                         "projects/p/locations/us/instances/c/dataTables/t/dataTableRows/r1")
        with self.assertRaisesRegex(ValueError, "not in data table"):
            a.bulk_delete_data_table_rows("t", ["projects/p/locations/us/instances/c/dataTables/other/dataTableRows/r"])

    def test_delete_table_force_param(self):
        a = self._adapter()
        a.delete_data_table("t")
        self.assertIsNone(a._request.call_args.kwargs.get("params"))
        a.delete_data_table("t", force=True)
        self.assertEqual(a._request.call_args.kwargs["params"], {"force": "true"})


if __name__ == "__main__":
    unittest.main()
