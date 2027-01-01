#!/usr/bin/env python3
"""Autonomous Persona Task Runner.

Executes operational tasks defined in knowledge/tasks/ against live SecOps endpoints,
evaluates telemetry against task evaluation rules, and generates structured
remediation reports for AI agents and human operators.

Usage:
    python scripts/run_persona_task.py --task task.ingestion_specialist.audit_feed_health
    python scripts/run_persona_task.py --task task.detection_engineer.review_rule_health
    python scripts/run_persona_task.py --list

Exit codes: 0 evaluated, 1 error (no verdict), 2 no evaluator for the task (NOT_EVALUATED).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tests.test_helpers import get_live_engine  # noqa: E402


HEALTHY = "HEALTHY"
WARNING = "WARNING"
CRITICAL = "CRITICAL"
ACTION_REQUIRED = "ACTION_REQUIRED"
INFO = "INFO"
NOT_EVALUATED = "NOT_EVALUATED"


@dataclass
class TaskResult:
    """Outcome of one task evaluation. Evaluators read real report fields only."""

    verdict: str
    findings: List[str] = field(default_factory=list)
    telemetry: Dict[str, Any] = field(default_factory=dict)


def evaluate_feed_health(engine: Any, rules: Dict[str, Any]) -> TaskResult:
    print("[*] Executing capability 'feed.audit_health'...")
    res = engine.audit_feed_health()
    broken_states = {"FAILED", "SILENT_PUSH_STOP"}
    degraded_states = {"HIGH_LATENCY", "IRREGULAR"}
    broken = [f for f in res.findings if f.status.value in broken_states]
    degraded = [f for f in res.findings if f.status.value in degraded_states]
    out = TaskResult(verdict=HEALTHY, telemetry={
        "total_feeds_audited": res.total_feeds_audited,
        "healthy_count": res.healthy_count,
        "failed_or_silent": len(broken),
        "high_latency_or_irregular": len(degraded),
        "inactive_count": res.inactive_count,
        "unknown_count": res.unknown_count,
        "health_hub_available": res.health_hub_available,
    })
    max_unhealthy = rules.get("max_unhealthy_feeds", 0)
    if len(broken) > max_unhealthy:
        out.verdict = CRITICAL
        out.findings.append(f"{len(broken)} feed(s) failed or stopped sending (threshold: {max_unhealthy}).")
    elif degraded:
        out.verdict = WARNING
        out.findings.append(f"{len(degraded)} feed(s) have high latency or irregular volume.")
    else:
        out.findings.append(f"No failed, silent, high-latency or irregular feeds among {res.total_feeds_audited} audited.")
    for f in broken + degraded:
        detail = f.anomaly_description or f.state or "no detail"
        out.findings.append(f"  - {f.feed_name or f.feed_id} [{f.status.value}]: {detail}")
    for err in res.telemetry_errors:
        out.findings.append(f"Telemetry error (results may be incomplete): {err}")
    if not res.health_hub_available and out.verdict == HEALTHY:
        out.verdict = WARNING
        out.findings.append("Health Hub telemetry was unavailable; feed states come from feed configuration only.")
    return out


def evaluate_rule_health(engine: Any, rules: Dict[str, Any]) -> TaskResult:
    print("[*] Executing capability 'rule.audit_health'...")
    rule_res = engine.audit_rule_health()
    failing = [f for f in rule_res.findings if f.status.value in ("EXECUTION_ERROR", "COMPILATION_ERROR")]

    print("[*] Executing capability 'curated_detections.audit_health'...")
    curated = engine.audit_curated_detections_health()
    total_rulesets = curated.summary["total_rulesets"]
    deployed = curated.summary["total_rulesets_deployed"]
    enabled_pct: Optional[float] = (100.0 * deployed / total_rulesets) if total_rulesets else None

    out = TaskResult(verdict=HEALTHY, telemetry={
        "total_rules_audited": rule_res.total_rules_audited,
        "failing_rule_count": len(failing),
        "healthy_rule_count": rule_res.healthy_count,
        "curated_rulesets": total_rulesets,
        "curated_rulesets_deployed": deployed,
        "curated_enabled_pct": None if enabled_pct is None else round(enabled_pct, 1),
        "curated_findings": len(curated.health_findings),
    })
    max_errors = rules.get("max_execution_errors", 0)
    min_curated = rules.get("min_curated_enabled_pct", 60.0)
    if len(failing) > max_errors:
        out.verdict = CRITICAL
        out.findings.append(f"{len(failing)} rule(s) have execution or compilation errors:")
        for fr in failing:
            out.findings.append(f"  - {fr.display_name} (ID: {fr.rule_id}): {fr.details}")
            for rem in fr.remediation_steps or []:
                out.findings.append(f"    - Remediation: {rem}")
    if enabled_pct is None:
        out.verdict = out.verdict if out.verdict == CRITICAL else WARNING
        out.findings.append("No curated rulesets were returned; curated enablement could not be computed.")
    elif enabled_pct < min_curated:
        out.verdict = out.verdict if out.verdict == CRITICAL else WARNING
        out.findings.append(f"{deployed} of {total_rulesets} curated rulesets are deployed ({enabled_pct:.1f}%, threshold {min_curated}%).")
    if out.verdict == HEALTHY:
        out.findings.append("Custom rule execution and curated detection deployment are within thresholds.")
    for err in rule_res.telemetry_errors:
        out.findings.append(f"Telemetry error (results may be incomplete): {err}")
    return out


def evaluate_dashboard_health(engine: Any, rules: Dict[str, Any]) -> TaskResult:
    print("[*] Executing capability 'dashboard.audit_health' (validating widget queries)...")
    res = engine.audit_dashboard_health(lookback_days=7, validate_queries=True, max_deep_dashboards=20)
    out = TaskResult(verdict=HEALTHY, telemetry={
        "total_dashboards_audited": res.total_dashboards_audited,
        "broken_query_count": res.broken_query_count,
        "empty_dashboard_count": res.empty_dashboard_count,
        "unknown_count": res.unknown_count,
    })
    out.findings.append(
        "Proxy check: validates dashboard widget queries. It does not measure search latency or failure rate."
    )
    broken = [f for f in res.findings if f.status.value == "BROKEN_QUERY"]
    if res.broken_query_count:
        out.verdict = WARNING
        out.findings.append(f"{res.broken_query_count} broken widget quer(ies) across {len(broken)} dashboard(s):")
        for f in broken:
            out.findings.append(f"  - {f.display_name}: {f.details}")
    else:
        out.findings.append(f"No broken widget queries across {res.total_dashboards_audited} dashboard(s).")
    if res.unknown_count:
        out.findings.append(f"{res.unknown_count} dashboard(s) could not be inspected.")
    return out


def evaluate_identity_access(engine: Any, rules: Dict[str, Any]) -> TaskResult:
    print("[*] Executing capability 'data_rbac.scope.search'...")
    res = engine.search_data_access_scopes()
    return TaskResult(
        verdict=INFO,
        telemetry={"data_access_scopes_count": len(res.scopes), "total_count": res.total_count},
        findings=[
            f"{len(res.scopes)} data access scope(s) found.",
            "Report only: scope assignment and role drift thresholds are not evaluated yet.",
        ],
    )


def evaluate_tier1_triage(engine: Any, rules: Dict[str, Any]) -> TaskResult:
    print("[*] Executing capability 'case.search' for Critical and High cases...")
    batch = engine.search_cases(page_size=50, priorities=["CRITICAL", "HIGH"])
    open_cases = [c for c in batch.results if not c.is_closed]
    unassigned = [c for c in open_cases if not c.user_assigned]
    out = TaskResult(verdict=HEALTHY, telemetry={
        "cases_returned": len(batch.results),
        "total_matching": batch.total_count,
        "open_high_priority": len(open_cases),
        "open_unassigned": len(unassigned),
    })
    if open_cases:
        out.verdict = ACTION_REQUIRED
        out.findings.append(f"{len(open_cases)} open Critical/High case(s) in the first {len(batch.results)} returned.")
        for c in open_cases[:5]:
            owner = c.user_assigned or "unassigned"
            out.findings.append(f"  - Case #{c.case_id}: {c.title} ({c.priority.value}, stage {c.stage}, {owner})")
    else:
        out.findings.append("No open Critical or High cases.")
    out.findings.append("Not checked by this runner: SLA countdowns and playbook failures (run case.triage and playbook.audit_health).")
    return out


EVALUATORS: Dict[str, Callable[[Any, Dict[str, Any]], TaskResult]] = {
    "task.ingestion_specialist.audit_feed_health": evaluate_feed_health,
    "task.detection_engineer.review_rule_health": evaluate_rule_health,
    "task.platform_engineer.check_udm_search_performance": evaluate_dashboard_health,
    "task.platform_engineer.audit_identity_access": evaluate_identity_access,
    "task.tier1_analyst.triage_high_priority_cases": evaluate_tier1_triage,
}



def find_task_file(task_id_or_path: str) -> Optional[Path]:
    p = Path(task_id_or_path)
    if p.exists() and p.is_file():
        return p

    # Search knowledge/tasks/
    tasks_dir = REPO_ROOT / "secops_engine_sdk" / "knowledge" / "tasks"
    for path in tasks_dir.rglob("*.md"):
        try:
            content = path.read_text(encoding="utf-8")
            if content.startswith("---"):
                _, fm_str, _ = content.split("---", 2)
                fm = yaml.safe_load(fm_str)
                if fm.get("id") == task_id_or_path:
                    return path
        except Exception:
            continue
    return None


def parse_markdown_sections(body: str) -> Dict[str, str]:
    sections: Dict[str, str] = {}
    current_title = "preamble"
    current_lines = []

    for line in body.splitlines():
        if line.startswith("## "):
            if current_lines:
                sections[current_title] = "\n".join(current_lines).strip()
                current_lines = []
            current_title = line[3:].strip()
        else:
            current_lines.append(line)

    if current_lines:
        sections[current_title] = "\n".join(current_lines).strip()

    return sections


def run_task(task_path: Path) -> int:
    raw = task_path.read_text(encoding="utf-8")
    if not raw.startswith("---"):
        print(f"Error: {task_path} missing YAML frontmatter.")
        return 1

    _, fm_str, body = raw.split("---", 2)
    meta = yaml.safe_load(fm_str)
    sections = parse_markdown_sections(body)

    task_id = meta.get("id")
    persona_id = meta.get("persona")
    title = meta.get("title")
    capabilities = meta.get("capabilities_used", [])
    eval_rules = meta.get("evaluation_rules", {})

    print("=" * 70)
    print(f"EXECUTING TASK: {title}")
    print(f"Task ID:   {task_id}")
    print(f"Persona:   {persona_id}")
    print(f"Capabilities: {', '.join(capabilities)}")
    print("=" * 70)

    print("\n[*] Connecting to SecOps Engine & Live Tenant...")
    try:
        engine = get_live_engine()
    except Exception as e:
        print(f"Failed to connect to SecOps Engine: {e}")
        return 1

    evaluator = EVALUATORS.get(task_id)
    if evaluator is None:
        result = TaskResult(
            verdict=NOT_EVALUATED,
            findings=[
                f"No evaluator is implemented for {task_id}; nothing was checked. "
                f"Run the runbook steps manually with: {', '.join(capabilities)}."
            ],
        )
    else:
        try:
            result = evaluator(engine, eval_rules)
        except Exception as e:  # surface the real failure; never report a verdict on error
            print(f"\nTask evaluation failed: {type(e).__name__}: {e}")
            return 1
    verdict, findings, telemetry = result.verdict, result.findings, result.telemetry

    # Output Evaluation Summary
    print("\n" + "-" * 70)
    print(f"TASK EVALUATION VERDICT: [{verdict}]")
    print("-" * 70)
    print("Telemetry Metrics:")
    for k, v in telemetry.items():
        print(f"  • {k}: {v}")

    print("\nFindings:")
    for f in findings:
        print(f"  • {f}")

    # Remediation
    remediation_key = next((k for k in sections if "remediation" in k.lower() or "escalation" in k.lower()), None)
    if remediation_key:
        print("\n" + "-" * 70)
        print(f"RUNBOOK REMEDIATION ({remediation_key}):")
        print("-" * 70)
        print(sections[remediation_key])

    print("\n" + "=" * 70)
    print(f"Execution complete. Verdict: {verdict}")
    print("=" * 70)
    return 2 if verdict == NOT_EVALUATED else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Autonomous Persona Task Runner")
    parser.add_argument("--task", type=str, help="Task ID or markdown path to execute")
    parser.add_argument("--list", action="store_true", help="List all available tasks")
    args = parser.parse_args()

    if args.list:
        print("Available Operational Tasks:")
        tasks_dir = REPO_ROOT / "secops_engine_sdk" / "knowledge" / "tasks"
        for p in sorted(tasks_dir.rglob("*.md")):
            try:
                content = p.read_text(encoding="utf-8")
                if content.startswith("---"):
                    _, fm_str, _ = content.split("---", 2)
                    fm = yaml.safe_load(fm_str)
                    print(f"  • {fm.get('id', 'unknown'):<50} [{fm.get('persona', 'unknown')}]")
            except Exception:
                continue
        return 0

    if not args.task:
        parser.print_help()
        return 1

    task_file = find_task_file(args.task)
    if not task_file:
        print(f"Error: Task '{args.task}' not found in knowledge/tasks/")
        return 1

    return run_task(task_file)


if __name__ == "__main__":
    sys.exit(main())
