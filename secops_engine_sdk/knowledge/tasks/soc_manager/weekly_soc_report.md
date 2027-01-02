---
id: task.soc_manager.weekly_soc_report
title: Produce the weekly SOC report and export the metrics
type: task
persona: persona.soc_manager
trigger:
- scheduled_weekly
- on_demand
capabilities_used:
- soc.metrics
- soar.sla_definition.search
- data_table.get
- data_table.create
- data_table.list_rows
- data_table.add_rows
- data_table.delete_rows
related_concepts:
- concept.soc_metrics
- concept.soar_case_lifecycle
related_features:
- feature.siem.data_tables
evaluation_rules:
  calendar_week: monday_to_monday_utc
  never_duplicate_a_week: true
  create_tables_only_when_asked: true
status: stable
description: Report last calendar week's MTTx KPIs against the week before, with outcomes, noisy
  rules, SLA and workload, and export one row per week and priority to CSV or data tables.
generated:
  by: jetski/agent
  at: '2027-01-02T08:30:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: sdk-weekly-soc-report
  resource: runbooks/operations/weekly_soc_report.py
  title: Weekly SOC report runbook (calendar weeks, export, replace)
- id: sdk-soc-metrics-concept
  resource: knowledge/concepts/soc_metrics.md
  title: SOC metrics definitions (MTTx, configurable stages and tags)
- id: google-secops-data-tables
  resource: https://cloud.google.com/chronicle/docs/investigation/data-tables
  title: Use data tables (Google SecOps documentation)
---

# Produce the weekly SOC report and export the metrics

## 1. Intent
Answer "how did the SOC do last week, and is it getting better or worse?" with the SOC's own
MTTx definitions, and keep a weekly history that can be charted.

## 2. Preconditions
- MTTx definitions for this SOC (`concept.soc_metrics`): the first-action activity, containment
  and resolved stages, and which case tags mean true positive, benign or false positive. The
  defaults are a template; on gus-sdl the outcome tags are `Triage Agent:TRUE_POSITIVE` and
  `Triage Agent:FALSE_POSITIVE`, so `outcome_tags` must map them or every outcome is unknown.
- Optional targets (good and OK thresholds per KPI, in seconds). Without them, no status is shown.
  `EXAMPLE_TARGETS` in the runbook is a starting point, not a standard.
- For data table export, the SOC Manager toolset (`build_persona_toolset(engine, "soc_manager")`).

## 3. Procedure

### Step 1: Build the report
`build_weekly_report(engine, definitions=..., targets=...)` runs `soc.metrics` for the last
full calendar week (Monday 00:00 to Monday 00:00 UTC) and the week before, then
`render_markdown(report)`. Pass `week_start` (a Monday) for another week. CLI:
`python -m secops_engine_sdk.runbooks.operations.weekly_soc_report`. Weeks are always UTC, so
exports from different runs and people line up; there is no timezone option.

### Step 2: Read it honestly
- Median and p90 are the headline figures; the mean is skewed by replayed or late data.
- Read each KPI with its completion rate. Cases created last week that are still open have no
  MTTR yet, so a low completion rate means the MTTR figure will change. Figures are as of
  `observed_until`; a re-export later in the week records the matured values.
- Act on the warnings: unmapped outcome tags, an unused containment stage, root cause "Other"
  on most closures, or no SLA definitions (zero breaches then means nothing).

### Step 3: Export (optional)
- `export_report(engine, report, csv_base=..., table_base=...)` writes `<base>_summary` (one row
  per week and priority, KPI columns side by side) and, with `include_cases=True`,
  `<base>_cases` (one row per case).
- Data tables are created only with `create_tables=True`, and columns (name and type) are checked
  before any write. Rows for a week that is already exported are refused; `replace=True` deletes
  that week's rows and writes them again, which is how a week is corrected after definitions
  change. Rows are read back and counted after writing.
- Metric columns are STRING because data table NUMBER columns reject empty values and a KPI can
  have no value; an empty cell means "not available", never zero.

### Step 4: Share
Share the Markdown report. Scheduling (cron, a CI job or an agent harness) stays outside the SDK.

## 4. Limits (verified on gus-sdl, 2027-01-02)
- `soc.metrics` windows must start within the last 90 days.
- A week of about 1,000 cases takes about 11 to 13 seconds per `soc.metrics` call; the report makes
  two calls.
- MTTC is empty on gus-sdl: no case enters a containment stage. Map the stage the SOC uses.
- `dataTableRows:bulkCreate` accepts at most 1,000 rows per call; the runbook sends 500.
- Per-row deletes have a per-minute quota ("DataTableRow Delete requests"): replacing a week of
  about 860 case rows one at a time hit it. `replace` uses `data_table.delete_rows`
  (`dataTableRows:bulkDelete`, v1beta; v1 returns 404), 1,000 rows per request.
