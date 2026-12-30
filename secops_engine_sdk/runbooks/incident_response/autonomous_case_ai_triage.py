#!/usr/bin/env python3
"""Autonomous Incident Response & AI Triage Runbook.

Orchestrates deep AI-driven case investigation by delegating to the SecOps Engine's
canonical `case.ai_investigate` capability:
1. Gemini AI Summary Retrieval & Extraction: Fetches and parses case narrative, reasons, and next steps.
2. IOC & Telemetry Parsing: Identifies IP addresses, user identities, and file hashes.
3. Autonomous Threat Hunting (UDM Search): Executes UDM queries across Chronicle event store.
4. Case Escalation & Audit Trail: Sets incident state, escalates alert priority, and posts audit comments.
"""

from __future__ import annotations

import argparse
import sys
from typing import Optional

from secops_engine_sdk.engine.domain import CaseAiInvestigationResult
from secops_engine_sdk.engine.facade import SecOpsEngine
from secops_engine_sdk.engine.workflows.case_ai_investigation import extract_indicators

# Canonical alias for backward compatibility
AutonomousTriageResult = CaseAiInvestigationResult


def _extract_indicators(text: str) -> tuple[list[str], list[str]]:
    """Legacy helper for backward compatibility; delegates to extract_indicators."""
    ips, users, _ = extract_indicators(text)
    return ips, users


def run_autonomous_case_ai_triage(
    case_id: str,
    hunt_lookback_days: int = 14,
    hunt_receive_limit: int = 50,
    summary_timeout_sec: float = 90.0,
    dry_run: bool = True,
    escalate_on_findings: bool = True,
    force_escalate: bool = False,
    post_comment: bool = True,
    engine: Optional[SecOpsEngine] = None,
) -> CaseAiInvestigationResult:
    """Executes the Autonomous AI Case Triage Runbook via SecOpsEngine.ai_investigate_case.

    Args:
        case_id: Required target SecOps case identifier.
        hunt_lookback_days: Days of historical event telemetry to query.
        hunt_receive_limit: Event cap per indicator hunt query.
        summary_timeout_sec: Maximum time to poll while Gemini AI generates the case summary.
        dry_run: Defaults to True (read-only preview). Pass False to execute mutations.
        escalate_on_findings: When True (default), escalates incident/priority only if
            historical UDM hunt telemetry corroborates extracted indicators.
        force_escalate: If True and not dry_run, escalates unconditionally regardless of hunt count.
        post_comment: When True and not dry_run, posts the audit report to the case wall.
        engine: Optional SecOpsEngine instance.

    Returns:
        CaseAiInvestigationResult containing all telemetry, findings, and action statuses.
    """
    if not case_id or not str(case_id).strip():
        raise ValueError("case_id is required and must be a non-empty string.")
    if engine is None:
        engine = SecOpsEngine()

    want_escalation = force_escalate or escalate_on_findings
    print(f"[*] Starting Autonomous IR Runbook for Case {case_id} (dry_run={dry_run})...\n")

    res = engine.ai_investigate_case(
        case_id=case_id,
        hunt_lookback_days=hunt_lookback_days,
        hunt_receive_limit=hunt_receive_limit,
        summary_timeout_sec=summary_timeout_sec,
        escalate_incident=want_escalation,
        escalate_alert_priority="PRIORITY_CRITICAL" if want_escalation else None,
        post_comment=post_comment,
        dry_run=dry_run,
        escalate_only_on_findings=not force_escalate,
    )

    print(f"[+] Case Summary state: {res.summary_state}")
    if res.summary_text:
        print(f"    Summary: {res.summary_text[:140]}...\n")

    print("[+] Extracted Indicators:")
    print(f"    - IP Addresses: {res.extracted_ips}")
    print(f"    - Target Users: {res.extracted_users}")
    print(f"    - File Hashes:  {res.extracted_hashes}\n")

    print(f"[+] UDM Threat Hunt Telemetry: {len(res.hunt_results)} indicator(s) queried.")
    for ioc, count in res.hunt_results.items():
        print(f"    - {ioc}: {count if count >= 0 else 'Error/No Access'} events found")
    print()

    print("[+] Escalation & Audit Summary:")
    print(f"    - Incident Marked: {res.incident_marked}")
    print(f"    - Alert Escalated: {res.alert_escalated}")
    print(f"    - Audit Comment Posted: {res.comment_posted}\n")

    print("[*] Autonomous Runbook Complete.")
    return res


def main():
    parser = argparse.ArgumentParser(description="Autonomous Incident Response & AI Triage Runbook")
    parser.add_argument("--case-id", "-c", required=True, help="Target SecOps case ID (required)")
    parser.add_argument("--lookback-days", type=int, default=14, help="Threat hunt telemetry lookback days (default: 14)")
    parser.add_argument("--limit", type=int, default=50, help="Per-query threat hunt event cap (default: 50)")
    parser.add_argument("--timeout", type=float, default=90.0, help="Summary polling timeout in seconds (default: 90)")
    mode_grp = parser.add_mutually_exclusive_group()
    mode_grp.add_argument("--dry-run", dest="dry_run", action="store_true", default=True, help="Execute in read-only preview mode (default)")
    mode_grp.add_argument("--apply", "--no-dry-run", dest="dry_run", action="store_false", help="Apply live case mutations when corroborated")
    parser.add_argument("--force-escalate", action="store_true", help="Escalate to incident/PRIORITY_CRITICAL even without hunt hits (requires --apply)")
    args = parser.parse_args()

    res = run_autonomous_case_ai_triage(
        case_id=args.case_id,
        hunt_lookback_days=args.lookback_days,
        hunt_receive_limit=args.limit,
        summary_timeout_sec=args.timeout,
        dry_run=args.dry_run,
        force_escalate=args.force_escalate,
    )
    if res.summary_state not in ("SUCCESSFUL", "IN_PROGRESS", "PENDING_START"):
        sys.exit(1)


if __name__ == "__main__":
    main()
