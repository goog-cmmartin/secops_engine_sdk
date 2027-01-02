#!/usr/bin/env python3
"""Weekly SOC report: calendar-week MTTx KPIs with week-over-week change and optional export.

Builds on ``soc.metrics``. For a calendar week (Monday 00:00 to Monday 00:00 in the SOC's
timezone; default the last full week) it reports MTTD, MTTA, MTTC, MTTR and ingestion latency
(median, p90, mean, completion rate) overall and per priority, compares them with the week
before, and lists outcome mix, noisiest rules, SLA breaches, automation and workload.

MTTx definitions differ per SOC, so this is a template and baseline: pass ``definitions``
(stages, tags, first action; see ``MttxDefinitions``) and optional ``targets`` (good and OK
thresholds per KPI). Without targets no status is shown.

Exports (optional):
- CSV files: ``<base>_summary.csv`` (one row per week and priority) and ``<base>_cases.csv``.
- Data tables ``<base>_summary`` and ``<base>_cases`` with the same columns. Tables are only
  created with ``create_tables=True``; columns are checked before writing; rows for a week
  that is already exported are refused unless ``replace=True`` (deletes that week's rows and
  writes them again), so re-runs never duplicate a week.

Cases are those created in the week; their actions are counted up to the run time, so a past
week's figures keep maturing while its cases are still open. Each row records
``observed_until`` and ``exported_at``.

Usage:
    python -m secops_engine_sdk.runbooks.operations.weekly_soc_report --out report.md
    python -m secops_engine_sdk.runbooks.operations.weekly_soc_report --week-start 2026-12-21 \\
        --tz Europe/Amsterdam --csv ./mttx --data-table mttx --create-tables
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from itertools import zip_longest
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from zoneinfo import ZoneInfo

KPIS: Tuple[str, ...] = ("mttd", "mtta", "mttc", "mttr", "ingest_latency")
KPI_LABELS = {"mttd": "MTTD", "mtta": "MTTA", "mttc": "MTTC", "mttr": "MTTR", "ingest_latency": "Ingestion latency"}
ALL = "ALL"
ROW_CHUNK = 500

# Data table NUMBER columns reject empty values, and a KPI can genuinely have no value (no case
# reached a containment stage, say). Writing 0 would fake a measurement, so only columns that are
# always present are NUMBER; the rest are STRING, where an empty value means "not available".
# Cast them to numbers in queries and spreadsheets.
SUMMARY_COLUMNS: List[Tuple[str, str]] = (
    [("week_start", "STRING"), ("week_end", "STRING"), ("timezone", "STRING"), ("priority", "STRING"),
     ("cases", "NUMBER")]
    + [(f"{k}_{s}", "STRING") for k in KPIS for s in ("median_s", "p90_s", "mean_s", "completion")]
    + [("closed", "STRING"), ("true_positive", "STRING"), ("benign", "STRING"), ("false_positive", "STRING"),
       ("unknown_outcome", "STRING"), ("automation_rate", "STRING"), ("sla_breaches", "STRING"),
       ("tenant", "STRING"), ("observed_until", "STRING"), ("exported_at", "STRING")]
)
CASE_COLUMNS: List[Tuple[str, str]] = (
    [("week_start", "STRING"), ("case_id", "STRING"), ("priority", "STRING"), ("environment", "STRING"),
     ("status", "STRING"), ("outcome", "STRING")]
    + [(f"{k}_s", "STRING") for k in KPIS]
    + [("tags", "STRING"), ("rules", "STRING"), ("tenant", "STRING"), ("observed_until", "STRING"),
       ("exported_at", "STRING")]
)

# Example targets (seconds, applied to the median unless "stat" is "p90"). A starting point to
# adapt, not a standard: MTTx targets are specific to each SOC.
EXAMPLE_TARGETS: Dict[str, Dict[str, Any]] = {
    "mtta": {"good": 15 * 60, "ok": 60 * 60},
    "mttc": {"good": 4 * 3600, "ok": 24 * 3600},
    "mttr": {"good": 24 * 3600, "ok": 72 * 3600},
}


# -- calendar weeks ------------------------------------------------------------------------

def week_bounds(week_start: Optional[str] = None, tz: str = "UTC",
                now: Optional[datetime] = None) -> Tuple[datetime, datetime]:
    """Returns (start, end) in UTC for the calendar week (Monday 00:00 to Monday 00:00 in ``tz``).

    ``week_start`` is a date (YYYY-MM-DD) that must be a Monday; default the last full week.
    """
    zone = ZoneInfo(tz)
    now = now or datetime.now(timezone.utc)
    if week_start:
        try:
            day = date.fromisoformat(week_start)
        except ValueError as exc:
            raise ValueError(f"week_start must be YYYY-MM-DD, got {week_start!r}.") from exc
        if day.weekday() != 0:
            raise ValueError(f"week_start {week_start} is a {day.strftime('%A')}; weeks start on Monday.")
    else:
        local_today = now.astimezone(zone).date()
        day = local_today - timedelta(days=local_today.weekday() + 7)
    start = datetime(day.year, day.month, day.day, tzinfo=zone)
    end_day = day + timedelta(days=7)
    end = datetime(end_day.year, end_day.month, end_day.day, tzinfo=zone)
    if end.astimezone(timezone.utc) > now:
        raise ValueError(f"The week starting {day} has not ended yet (ends {end.isoformat()}).")
    return start.astimezone(timezone.utc), end.astimezone(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# -- report --------------------------------------------------------------------------------

@dataclass
class WeeklySocReport:
    week_start: str  # local date, YYYY-MM-DD
    week_end: str
    timezone: str
    tenant: str
    generated_at: str
    current: Any  # SocMetrics
    previous: Any  # SocMetrics for the week before
    targets: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    status: Dict[str, str] = field(default_factory=dict)  # KPI -> good | ok | bad
    warnings: List[str] = field(default_factory=list)


def _val(stat: Any, name: str) -> Optional[float]:
    return getattr(stat, name, None) if stat is not None else None


def kpi_status(stat: Any, target: Dict[str, Any]) -> Optional[str]:
    """good, ok or bad for a KpiStat against {"good": s, "ok": s, "stat": "median"|"p90"}."""
    which = str(target.get("stat", "median")).lower()
    if which not in ("median", "p90"):
        raise ValueError(f"target stat must be 'median' or 'p90', got {which!r}.")
    value = _val(stat, f"{which}_s")
    if value is None:
        return None
    good, ok = float(target["good"]), float(target["ok"])
    if good > ok:
        raise ValueError(f"target good ({good}) must not exceed ok ({ok}); lower is better.")
    return "good" if value <= good else "ok" if value <= ok else "bad"


def _validate_targets(targets: Optional[Dict[str, Dict[str, Any]]]) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for kpi, t in (targets or {}).items():
        if kpi not in KPIS:
            raise ValueError(f"Unknown target KPI {kpi!r}; valid: {list(KPIS)}.")
        if not isinstance(t, dict) or "good" not in t or "ok" not in t:
            raise ValueError(f"Target for {kpi} needs 'good' and 'ok' (seconds).")
        out[kpi] = dict(t)
    return out


def _tenant(engine: Any) -> str:
    adapter = getattr(engine, "adapter", None)
    return str(getattr(adapter, "customer_id", "") or "")


def build_weekly_report(engine: Any, week_start: Optional[str] = None, tz: str = "UTC",
                        definitions: Optional[Dict[str, Any]] = None,
                        targets: Optional[Dict[str, Dict[str, Any]]] = None,
                        environments: Optional[List[str]] = None, include_cases: bool = False,
                        now: Optional[datetime] = None) -> WeeklySocReport:
    """Runs ``soc.metrics`` for the calendar week and the week before, and assembles the report."""
    checked = _validate_targets(targets)
    start, end = week_bounds(week_start, tz, now)
    local_start = start.astimezone(ZoneInfo(tz)).date()
    current = engine.get_soc_metrics(days=7, end_time=_iso(end), definitions=definitions,
                                     environments=environments, include_cases=include_cases,
                                     include_workload=True)
    previous = engine.get_soc_metrics(days=7, end_time=_iso(start), definitions=definitions,
                                      environments=environments, include_workload=False)
    report = WeeklySocReport(
        week_start=local_start.isoformat(), week_end=(local_start + timedelta(days=7)).isoformat(),
        timezone=tz, tenant=_tenant(engine), generated_at=_iso(now or datetime.now(timezone.utc)),
        current=current, previous=previous, targets=checked,
    )
    for kpi, t in checked.items():
        s = kpi_status(current.kpis.get(kpi), t)
        if s:
            report.status[kpi] = s
    report.warnings = list(dict.fromkeys(list(current.warnings) + [f"Previous week: {w}" for w in previous.warnings]))
    if current.cases and (current.volume or {}).get("still_open"):
        report.warnings.append(
            f"{current.volume['still_open']} of {current.cases} cases created this week are still open; "
            "MTTR and completion rates will change as they close (figures as of observed_until).")
    return report


# -- rows ----------------------------------------------------------------------------------

def _num(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, float):
        return f"{value:.3f}".rstrip("0").rstrip(".") if value != int(value) else str(int(value))
    return str(value)


def summary_rows(report: WeeklySocReport, exported_at: str) -> List[Dict[str, str]]:
    """Option B rows: one per priority group (ALL first), KPI columns side by side."""
    m = report.current
    groups: List[Tuple[str, Dict[str, Any]]] = [(ALL, m.kpis)] + sorted((m.by_priority or {}).items())
    rows = []
    for prio, kpis in groups:
        row: Dict[str, str] = {"week_start": report.week_start, "week_end": report.week_end,
                               "timezone": report.timezone, "priority": prio}
        any_stat = next(iter(kpis.values()), None)
        row["cases"] = _num(_val(any_stat, "eligible") if prio != ALL else m.cases)
        for k in KPIS:
            st = kpis.get(k)
            for s, attr in (("median_s", "median_s"), ("p90_s", "p90_s"), ("mean_s", "mean_s"),
                            ("completion", "completion_rate")):
                row[f"{k}_{s}"] = _num(_val(st, attr))
        overall = prio == ALL
        outcomes = m.by_outcome or {}
        row.update({
            "closed": _num((m.volume or {}).get("closed")) if overall else "",
            "true_positive": _num(outcomes.get("TRUE_POSITIVE", 0)) if overall else "",
            "benign": _num(outcomes.get("BENIGN", 0)) if overall else "",
            "false_positive": _num(outcomes.get("FALSE_POSITIVE", 0)) if overall else "",
            "unknown_outcome": _num(outcomes.get("UNKNOWN", 0)) if overall else "",
            "automation_rate": _num((m.automation or {}).get("automation_rate")) if overall else "",
            "sla_breaches": _num((m.sla or {}).get("breaches")) if overall else "",
            "tenant": report.tenant, "observed_until": m.observed_until, "exported_at": exported_at,
        })
        rows.append({c: row.get(c, "") for c, _ in SUMMARY_COLUMNS})
    return rows


def case_rows(report: WeeklySocReport, exported_at: str) -> List[Dict[str, str]]:
    m = report.current
    rows = []
    for c in m.case_metrics or []:
        row = {"week_start": report.week_start, "case_id": c.case_id, "priority": c.priority,
               "environment": c.environment, "status": c.status, "outcome": c.outcome or "",
               "tags": ",".join(c.tags), "rules": ",".join(c.rules), "tenant": report.tenant,
               "observed_until": m.observed_until, "exported_at": exported_at}
        for k in KPIS:
            row[f"{k}_s"] = _num(getattr(c, k))
        rows.append({col: row.get(col, "") for col, _ in CASE_COLUMNS})
    return rows


# -- markdown ------------------------------------------------------------------------------

def _dur(seconds: Optional[float]) -> str:
    if seconds is None:
        return "n/a"
    s = float(seconds)
    if s < 120:
        return f"{s:.0f}s"
    if s < 7200:
        return f"{s / 60:.0f}m"
    if s < 172800:
        return f"{s / 3600:.1f}h"
    return f"{s / 86400:.1f}d"


def _pct(v: Optional[float]) -> str:
    return "n/a" if v is None else f"{v * 100:.0f}%"


def _delta(cur: Optional[float], prev: Optional[float]) -> str:
    if cur is None or prev is None:
        return "n/a"
    if prev == 0:
        return "n/a" if cur == 0 else "new"
    change = (cur - prev) / prev * 100
    return f"{change:+.0f}%"


def render_markdown(report: WeeklySocReport) -> str:
    m, p = report.current, report.previous
    lines = [f"# Weekly SOC report: week of {report.week_start}", "",
             f"- Week: {report.week_start} to {report.week_end} ({report.timezone}); tenant {report.tenant or 'n/a'}",
             f"- Cases created: {m.cases} (previous week {p.cases}); figures as of {m.observed_until}",
             "- Lower is better for every time KPI. Median and p90 are the headline figures.", ""]
    head = "| KPI | Median | p90 | Completion | Median vs previous week |"
    sep = "|---|---|---|---|---|"
    if report.status:
        head = head[:-1] + " Status |"
        sep += "---|"
    lines += ["## KPIs", "", head, sep]
    for k in KPIS:
        st, pst = m.kpis.get(k), p.kpis.get(k)
        if st is not None and getattr(st, "skipped", None):
            cells = [KPI_LABELS[k], "skipped", "", "", st.skipped]
        else:
            cells = [KPI_LABELS[k], _dur(_val(st, "median_s")), _dur(_val(st, "p90_s")),
                     _pct(_val(st, "completion_rate")),
                     f"{_delta(_val(st, 'median_s'), _val(pst, 'median_s'))} (was {_dur(_val(pst, 'median_s'))})"]
        if report.status:
            cells.append(report.status.get(k, ""))
        lines.append("| " + " | ".join(cells) + " |")
    lines += ["", "## By priority (median / p90)", "", "| Priority | Cases | MTTA | MTTC | MTTR |", "|---|---|---|---|---|"]
    for prio, kpis in sorted((m.by_priority or {}).items()):
        cnt = _val(next(iter(kpis.values()), None), "eligible")
        cells = [prio, _num(cnt)] + [f"{_dur(_val(kpis.get(k), 'median_s'))} / {_dur(_val(kpis.get(k), 'p90_s'))}"
                                     for k in ("mtta", "mttc", "mttr")]
        lines.append("| " + " | ".join(cells) + " |")
    vol, auto, sla = m.volume or {}, m.automation or {}, m.sla or {}
    lines += ["", "## Volume, outcomes and automation", "",
              f"- Created {vol.get('created', 0)}, closed {vol.get('closed', 0)}, still open {vol.get('still_open', 0)}, "
              f"reopened {vol.get('reopened', 0)}",
              "- Outcomes: " + (", ".join(f"{k} {v}" for k, v in sorted((m.by_outcome or {}).items())) or "none"),
              f"- Automation rate: {_pct(auto.get('automation_rate'))} ({auto.get('automatic', 0)} automatic, "
              f"{auto.get('manual', 0)} manual closures)",
              f"- SLA breaches: {sla.get('breaches', 0)} across {sla.get('cases_breached', 0)} cases"
              + (f". {sla['note']}" if sla.get("note") else "")]
    if m.rule_signal:
        lines += ["", "## Noisiest rules", "", "| Rule | Cases | TP | Benign | FP | Unknown | Signal |", "|---|---|---|---|---|---|---|"]
        for r in m.rule_signal[:10]:
            lines.append(f"| {r.rule} | {r.cases} | {r.true_positive} | {r.benign} | {r.false_positive} | "
                         f"{r.unknown} | {_pct(r.signal_ratio)} |")
    if m.closure_mix:
        lines += ["", "## Closure reasons", ""]
        lines += [f"- {c['reason'] or 'n/a'} / {c['root_cause'] or 'n/a'}: {c['cases']}" for c in m.closure_mix[:5]]
    if m.workload:
        lines += ["", "## Open workload now (all open cases, not only this week)", ""]
        lines += [f"- {w['assignee']}: {w['open_cases']}" for w in m.workload[:10]]
    if report.warnings:
        lines += ["", "## Warnings", ""] + [f"- {w}" for w in report.warnings]
    lines += ["", "## Definitions", ""] + [f"- {KPI_LABELS[k]}: {m.kpis[k].definition}" for k in KPIS if k in m.kpis]
    if report.targets:
        lines += ["", "Targets: " + "; ".join(
            f"{KPI_LABELS[k]} {t.get('stat', 'median')} good <= {_dur(t['good'])}, ok <= {_dur(t['ok'])}"
            for k, t in report.targets.items())]
    return "\n".join(lines) + "\n"


def report_to_dict(report: WeeklySocReport) -> Dict[str, Any]:
    from dataclasses import asdict
    return asdict(report)


# -- export --------------------------------------------------------------------------------

def write_csv(path: str, columns: List[Tuple[str, str]], rows: List[Dict[str, str]]) -> str:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=[c for c, _ in columns])
        w.writeheader()
        w.writerows(rows)
    return path


def column_info(columns: List[Tuple[str, str]]) -> List[Dict[str, Any]]:
    return [{"columnIndex": i, "originalColumn": name, "columnType": typ} for i, (name, typ) in enumerate(columns)]


def _is_not_found(exc: Exception) -> bool:
    return getattr(exc, "status", None) == 404


def _all_rows(engine: Any, table: str) -> List[Any]:
    rows: List[Any] = []
    token: Optional[str] = None
    while True:
        page = engine.list_data_table_rows(table, page_size=1000, page_token=token)
        rows.extend(page.rows if hasattr(page, "rows") else list(page))
        token = getattr(page, "next_page_token", None)
        if not token:
            return rows


def export_to_data_table(engine: Any, table: str, columns: List[Tuple[str, str]], rows: List[Dict[str, str]],
                         week_start: str, *, create: bool = False, replace: bool = False,
                         description: str = "") -> Dict[str, Any]:
    """Writes one week's rows to a data table; never duplicates a week. Returns what was done."""
    expected = [c for c, _ in columns]
    expected_typed = [(c, t) for c, t in columns]
    created = False
    try:
        dt = engine.get_data_table(table)
    except Exception as exc:  # noqa: BLE001 - only 404 is handled; anything else propagates
        if not _is_not_found(exc):
            raise
        if not create:
            raise RuntimeError(
                f"Data table '{table}' does not exist. Pass create_tables=True (--create-tables) to create it "
                f"with columns: {', '.join(f'{c} ({t})' for c, t in columns)}.") from exc
        dt = engine.create_data_table(table, display_name=table, description=description,
                                      column_info=column_info(columns))
        created = True
    actual = [(c.original_column, str(c.column_type or "STRING").upper())
              for c in sorted(dt.column_info, key=lambda c: c.column_index)]
    if actual != expected_typed:
        diff = [f"{i}: expected {e}, found {a}" for i, (e, a) in enumerate(zip_longest(expected_typed, actual))
                if e != a]
        raise RuntimeError(f"Data table '{table}' columns do not match (name, type): {'; '.join(diff[:5])}. "
                           "Use a new table name, or recreate the table.")
    week_idx = expected.index("week_start")
    existing = [] if created else [r for r in _all_rows(engine, table)
                                   if len(r.values) > week_idx and r.values[week_idx] == week_start]
    deleted = 0
    if existing:
        if not replace:
            raise RuntimeError(f"Data table '{table}' already has {len(existing)} rows for week {week_start}. "
                               "Pass replace=True (--replace) to delete and rewrite them.")
        engine.delete_data_table_rows(table, [r.row_id for r in existing])
        deleted = len(existing)
    for i in range(0, len(rows), ROW_CHUNK):
        chunk = rows[i:i + ROW_CHUNK]
        engine.add_data_table_rows(table, [{"values": [r[c] for c in expected]} for r in chunk])
    after = [r for r in _all_rows(engine, table) if len(r.values) > week_idx and r.values[week_idx] == week_start]
    result = {"table": table, "created": created, "deleted": deleted, "written": len(rows),
              "rows_for_week_after": len(after)}
    if len(after) != len(rows):
        raise RuntimeError(f"Read-back mismatch for '{table}' week {week_start}: wrote {len(rows)}, "
                           f"found {len(after)}. Result: {result}")
    return result


def export_report(engine: Any, report: WeeklySocReport, *, csv_base: Optional[str] = None,
                  table_base: Optional[str] = None, create_tables: bool = False, replace: bool = False,
                  include_cases: bool = False, exported_at: Optional[str] = None) -> Dict[str, Any]:
    """Exports the summary (and cases, if requested) to CSV and/or data tables."""
    stamp = exported_at or _iso(datetime.now(timezone.utc))
    outputs: List[Tuple[str, List[Tuple[str, str]], List[Dict[str, str]]]] = [
        ("summary", SUMMARY_COLUMNS, summary_rows(report, stamp))]
    if include_cases:
        outputs.append(("cases", CASE_COLUMNS, case_rows(report, stamp)))
    done: Dict[str, Any] = {"csv": [], "data_tables": []}
    for suffix, cols, rows in outputs:
        if csv_base:
            done["csv"].append(write_csv(f"{csv_base}_{suffix}.csv", cols, rows))
        if table_base:
            done["data_tables"].append(export_to_data_table(
                engine, f"{table_base}_{suffix}", cols, rows, report.week_start, create=create_tables,
                replace=replace, description=f"Weekly SOC {suffix} (soc.metrics), one row per "
                + ("week and priority" if suffix == "summary" else "case")))
    return done


# -- CLI -----------------------------------------------------------------------------------

def _load_json_arg(value: Optional[str]) -> Optional[Dict[str, Any]]:
    if not value:
        return None
    if os.path.exists(value):
        with open(value, encoding="utf-8") as fh:
            return json.load(fh)
    return json.loads(value)


def main(argv: Optional[Iterable[str]] = None, engine_factory: Optional[Callable[[], Any]] = None) -> int:
    ap = argparse.ArgumentParser(description="Weekly SOC report (calendar-week MTTx KPIs) with optional export.")
    ap.add_argument("--week-start", help="Monday of the week (YYYY-MM-DD); default the last full week")
    ap.add_argument("--tz", default="UTC", help="SOC timezone for week boundaries (default UTC)")
    ap.add_argument("--definitions", help="MTTx definitions as JSON or a JSON file path")
    ap.add_argument("--targets", help="KPI targets as JSON or a JSON file path, e.g. "
                                      '\'{"mtta": {"good": 900, "ok": 3600}}\'')
    ap.add_argument("--environment", action="append", dest="environments", help="Filter by environment (repeatable)")
    ap.add_argument("--out", help="Write the Markdown report here (default stdout)")
    ap.add_argument("--json", dest="json_out", help="Also write the full report as JSON here")
    ap.add_argument("--csv", dest="csv_base", help="Export CSVs to <base>_summary.csv (and _cases.csv)")
    ap.add_argument("--data-table", dest="table_base", help="Export to data tables <base>_summary (and _cases)")
    ap.add_argument("--include-cases", action="store_true", help="Also export one row per case")
    ap.add_argument("--create-tables", action="store_true", help="Create the data tables if missing")
    ap.add_argument("--replace", action="store_true", help="Replace rows already exported for this week")
    args = ap.parse_args(list(argv) if argv is not None else None)

    if engine_factory is None:
        from secops_engine_sdk.engine.facade import SecOpsEngine
        engine_factory = SecOpsEngine
    engine = engine_factory()
    report = build_weekly_report(engine, week_start=args.week_start, tz=args.tz,
                                 definitions=_load_json_arg(args.definitions), targets=_load_json_arg(args.targets),
                                 environments=args.environments, include_cases=args.include_cases)
    md = render_markdown(report)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(md)
        print(f"Report written to {args.out}", file=sys.stderr)
    else:
        print(md)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(report_to_dict(report), fh, indent=2, default=str)
    if args.csv_base or args.table_base:
        done = export_report(engine, report, csv_base=args.csv_base, table_base=args.table_base,
                             create_tables=args.create_tables, replace=args.replace,
                             include_cases=args.include_cases)
        print(json.dumps(done, indent=2), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
