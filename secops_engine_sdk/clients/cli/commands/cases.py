"""CLI commands: Cases, alerts, and Triage agent investigations."""

import sys




from secops_engine_sdk.clients.cli._common import make_engine
from secops_engine_sdk.engine.sanitizer import redact_secret_params


def _mask_secret_params(params):
    """Masks parameter values whose name looks like a credential (display only)."""
    return redact_secret_params(params)


def add_case_parser(subparsers):
    # Case Investigate command
    case_parser = subparsers.add_parser("case", help="Search cases, investigate workspace, and manage comments")
    case_sub = case_parser.add_subparsers(dest="case_action", required=True)
    case_show = case_sub.add_parser("show", help="Show full composite case workspace")
    case_show.add_argument("case_id", help="Case ID (e.g. 104185)")

    case_comment = case_sub.add_parser("comment", help="Add a comment to a case")
    case_comment.add_argument("case_id", help="Case ID (e.g. 104185)")
    case_comment.add_argument("text", help="Comment text")

    case_search_cmd = case_sub.add_parser("search", help="Search cases across text, priorities, stages, and tags")
    case_search_cmd.add_argument("query", nargs="?", default="", help="Search query text / keyword (default: '')")
    case_search_cmd.add_argument("--priority", "-p", action="append", default=[], help="Filter by priority (LOW, MEDIUM, HIGH, CRITICAL)")
    case_search_cmd.add_argument("--stage", "-s", action="append", default=[], help="Filter by stage (e.g. Triage, Investigation)")
    case_search_cmd.add_argument("--tag", "-t", action="append", default=[], help="Filter by tag")
    case_search_cmd.add_argument("--environment", "-env", action="append", default=[], help="Filter by environment")
    case_search_cmd.add_argument("--assignee", "-u", action="append", default=[], help="Filter by assignee user/role")
    case_search_cmd.add_argument("--important", action="store_true", default=None, help="Filter only important cases")
    case_search_cmd.add_argument("--limit", type=int, default=20, help="Results page size (default: 20)")
    case_search_cmd.add_argument("--page", type=int, default=0, help="Page number (default: 0)")

    case_list_cmd = case_sub.add_parser(
        "list",
        help="List cases with exact status/environment/priority filters (native cases collection, no time window)",
        description=(
            "List cases from the native cases collection. Unlike 'case search', this filters "
            "on exact open/closed status and has no time window, so long-lived open cases are included. "
            "Repeat a flag to OR values (e.g. -p CRITICAL -p HIGH); different flags are AND-ed."
        ),
    )
    case_list_cmd.add_argument("--status", type=str.upper, choices=["OPENED", "OPEN", "CLOSED"], default=None, help="Exact case status: OPENED (alias OPEN) or CLOSED")
    case_list_cmd.add_argument("--environment", "-env", action="append", default=[], help="Filter by environment (repeatable)")
    case_list_cmd.add_argument("--priority", "-p", action="append", default=[], help="Filter by priority: INFO, LOW, MEDIUM, HIGH, CRITICAL (repeatable)")
    case_list_cmd.add_argument("--stage", "-s", action="append", default=[], help="Filter by stage, e.g. Triage (repeatable)")
    case_list_cmd.add_argument("--assignee", "-u", action="append", default=[], help="Filter by assignee, e.g. @Tier1 (repeatable)")
    case_list_cmd.add_argument("--important", action="store_true", default=None, help="Only important cases")
    case_list_cmd.add_argument("--incident", action="store_true", default=None, help="Only cases marked as incidents")
    case_list_cmd.add_argument("--filter", default=None, help="Raw server filter AND-ed with the flags, e.g. 'createTime > 1791000000000'")
    case_list_cmd.add_argument("--order-by", default="createTime desc", help="Sort order (default: 'createTime desc'; also updateTime, priority)")
    case_list_cmd.add_argument("--limit", type=int, default=50, help="Maximum cases to fetch across pages (default: 50)")
    case_list_cmd.add_argument("--json", action="store_true", help="Output raw JSON")

    case_triage_single_cmd = case_sub.add_parser(
        "triage",
        help="End-to-end single case triage: investigation, Gemini AI summary, title/entity precedents, novelty, and updates",
    )
    case_triage_single_cmd.add_argument("case_id", help="Case ID to triage (e.g. 104839)")
    case_triage_single_cmd.add_argument("--summary", action="store_true", default=True, help="Fetch and analyze Gemini AI summary (default: True)")
    case_triage_single_cmd.add_argument("--no-summary", action="store_false", dest="summary", help="Skip Gemini AI summary")
    case_triage_single_cmd.add_argument("--precedents", action="store_true", default=True, help="Search historical title and entity precedents (default: True)")
    case_triage_single_cmd.add_argument("--no-precedents", action="store_false", dest="precedents", help="Skip precedent search")
    case_triage_single_cmd.add_argument("--update-stage", action="store_true", default=False, help="Auto-apply suggested stage update in SecOps")
    case_triage_single_cmd.add_argument("--comment", action="store_true", default=False, help="Post structured triage report as a case comment")
    case_triage_single_cmd.add_argument("--generate-prompts", action="store_true", default=False, help="Output ready-to-use Antigravity subagent dispatch prompts")
    case_triage_single_cmd.add_argument("--format", "-f", choices=["table", "json", "markdown"], default="table", help="Output format (default: table)")

    case_timeline_cmd = case_sub.add_parser(
        "timeline",
        help="Synthesize and display a chronological event timeline for a case",
    )
    case_timeline_cmd.add_argument("case_id", help="Case ID (e.g. 104839)")
    case_timeline_cmd.add_argument("--format", "-f", choices=["table", "json", "markdown"], default="table", help="Output format (default: table)")

    case_ai_cmd = case_sub.add_parser(
        "ai-investigate",
        aliases=["ai_investigate"],
        help="Deep autonomous AI case investigation: Gemini summary, IOC extraction, Chronicle UDM threat hunt, and escalation",
    )
    case_ai_cmd.add_argument("case_id", help="Case ID to investigate (e.g. 104655)")
    case_ai_cmd.add_argument("--lookback-days", type=int, default=14, help="Threat hunt telemetry lookback days (default: 14)")
    case_ai_cmd.add_argument("--limit", type=int, default=50, help="Per-indicator hunt event cap (default: 50)")
    case_ai_cmd.add_argument("--timeout", type=float, default=90.0, help="Gemini summary timeout in seconds (default: 90.0)")
    case_ai_cmd.add_argument("--escalate-incident", action="store_true", default=False, help="Escalate case incident flag")
    case_ai_cmd.add_argument("--escalate-priority", choices=["PRIORITY_LOW", "PRIORITY_MEDIUM", "PRIORITY_HIGH", "PRIORITY_CRITICAL"], help="Escalate primary alert priority")
    case_ai_cmd.add_argument("--comment", action="store_true", default=False, help="Post structured investigation report as a case comment")
    case_ai_cmd.add_argument("--dry-run", action="store_true", default=False, help="Perform read-only investigation without mutations")
    case_ai_cmd.add_argument("--format", "-f", choices=["table", "json", "markdown"], default="table", help="Output format (default: table)")

    case_comments_cmd = case_sub.add_parser(
        "comments",
        help="List analyst comments and AI assessment notes for a case",
    )
    case_comments_cmd.add_argument("case_id", help="Case ID (e.g. 104185)")
    case_comments_cmd.add_argument("--format", "-f", choices=["table", "json", "markdown"], default="table", help="Output format (default: table)")

    case_wall_cmd = case_sub.add_parser(
        "wall",
        help="Retrieve the complete SOAR case activity wall records",
    )
    case_wall_cmd.add_argument("case_id", help="Case ID (e.g. 104839)")
    case_wall_cmd.add_argument("--limit", "-n", type=int, default=50, help="Number of records to retrieve (default: 50)")
    case_wall_cmd.add_argument("--type", choices=["CASE_STATUS_CHANGE", "CASE_ACTION", "CASE_COMMENT"], help="Filter by activity type")
    case_wall_cmd.add_argument("--page-token", help="Pagination token for subsequent pages")
    case_wall_cmd.add_argument("--format", "-f", choices=["table", "json", "markdown"], default="table", help="Output format (default: table)")

    case_triage_cmd = case_sub.add_parser(
        "orchestrate-triage",
        aliases=["triage-batch"],
        help="Batch retrieve latest SOAR cases, perform deep investigation, and derive triage verdicts",
    )
    case_triage_cmd.add_argument("--case-id", "-c", action="append", default=[], help="Specific Case ID(s) to triage (can be specified multiple times)")
    case_triage_cmd.add_argument("--limit", "-n", type=int, default=5, help="Number of cases to retrieve and triage (default: 5)")
    case_triage_cmd.add_argument("--all-statuses", action="store_true", default=False, help="Include closed cases (default: open only)")
    case_triage_cmd.add_argument("--query", "-q", default="", help="Optional search query filter")
    case_triage_cmd.add_argument("--priority", "-p", action="append", default=[], help="Filter by priority (LOW, MEDIUM, HIGH, CRITICAL)")
    case_triage_cmd.add_argument("--stage", "-s", action="append", default=[], help="Filter by stage")
    case_triage_cmd.add_argument("--tag", "-t", action="append", default=[], help="Filter by tag")
    case_triage_cmd.add_argument("--environment", "-env", action="append", default=[], help="Filter by environment")
    case_triage_cmd.add_argument("--assignee", "-u", action="append", default=[], help="Filter by assignee")
    case_triage_cmd.add_argument("--summary", action="store_true", default=False, help="Fetch Gemini AI case summaries for each candidate (default: False)")
    case_triage_cmd.add_argument("--precedents", action="store_true", default=True, help="Search historical title and entity precedents (default: True)")
    case_triage_cmd.add_argument("--no-precedents", action="store_false", dest="precedents", help="Skip precedent search")
    case_triage_cmd.add_argument("--format", "-f", choices=["table", "json", "markdown"], default="table", help="Output format (default: table)")
    case_triage_cmd.add_argument("--generate-prompts", action="store_true", default=False, help="Output ready-to-use Antigravity subagent dispatch prompts")

    case_update_cmd = case_sub.add_parser("update", help="Update case attributes (assignee, stage, incident, priority)")
    case_update_cmd.add_argument("case_id", help="Case ID (e.g. 104185)")
    case_update_cmd.add_argument("--assignee", "-a", help="Assign to SOC role (@Tier1) or user GUID")
    case_update_cmd.add_argument("--stage", "-s", help="Set lifecycle stage (e.g. Assessment, Investigation, Incident)")
    case_update_cmd.add_argument("--incident", action="store_true", default=None, help="Mark case as incident")
    case_update_cmd.add_argument("--no-incident", action="store_false", dest="incident", help="Unmark case as incident")
    case_update_cmd.add_argument("--priority", "-p", help="Set priority (LOW, MEDIUM, HIGH, CRITICAL)")

    case_assign_cmd = case_sub.add_parser("assign", help="Assign case to SOC role (@Role) or user GUID/email")
    case_assign_cmd.add_argument("case_id", help="Case ID (e.g. 104185)")
    case_assign_cmd.add_argument("--to", required=True, help="Target role (@Tier1) or user GUID / email")

    case_stage_cmd = case_sub.add_parser("set-stage", help="Update case lifecycle stage")
    case_stage_cmd.add_argument("case_id", help="Case ID (e.g. 104185)")
    case_stage_cmd.add_argument("--stage", "-s", required=True, help="Target stage (e.g. Assessment, Investigation, Incident)")

    case_incident_cmd = case_sub.add_parser("set-incident", help="Mark or unmark case as incident")
    case_incident_cmd.add_argument("case_id", help="Case ID (e.g. 104185)")
    case_incident_cmd.add_argument("--incident", action="store_true", default=True, help="Mark as incident (default)")
    case_incident_cmd.add_argument("--no-incident", action="store_false", dest="incident", help="Unmark as incident")

    case_close_cmd = case_sub.add_parser("close", help="Close cases (also closes their open alerts)")
    case_close_cmd.add_argument("case_ids", nargs="+", help="One or more case IDs")
    case_close_cmd.add_argument("--reason", required=True,
                                help="MALICIOUS, NOT_MALICIOUS, MAINTENANCE, INCONCLUSIVE or UNKNOWN")
    case_close_cmd.add_argument("--root-cause", required=True,
                                help="Root cause configured for the reason (see: secops case-config close-reasons)")
    case_close_cmd.add_argument("--comment", required=True, help="Closing comment")
    case_close_cmd.add_argument("--yes", action="store_true", help="Confirm closing more than 10 cases")
    case_close_cmd.add_argument("--json", action="store_true", help="Print the result as JSON")

    case_reopen_cmd = case_sub.add_parser("reopen", help="Reopen closed cases")
    case_reopen_cmd.add_argument("case_ids", nargs="+", help="One or more case IDs")
    case_reopen_cmd.add_argument("--comment", required=True, help="Reopen comment")
    case_reopen_cmd.add_argument("--yes", action="store_true", help="Confirm reopening more than 10 cases")
    case_reopen_cmd.add_argument("--json", action="store_true", help="Print the result as JSON")

    case_alert_close_cmd = case_sub.add_parser(
        "alert-close", help="Close one alert in a case (not the last open alert; close the case for that)")
    case_alert_close_cmd.add_argument("case_id", help="Case ID")
    case_alert_close_cmd.add_argument("alert_id", help="Numeric case alert ID or resource name")
    case_alert_close_cmd.add_argument("--reason", required=True, help="Close reason")
    case_alert_close_cmd.add_argument("--root-cause", required=True, help="Root cause configured for the reason")
    case_alert_close_cmd.add_argument("--comment", required=True, help="Closing comment")

    case_alert_prio_cmd = case_sub.add_parser("alert-priority", help="Update priority level of a specific case alert")
    case_alert_prio_cmd.add_argument("case_id", help="Case ID (e.g. 104185)")
    case_alert_prio_cmd.add_argument("alert_id", help="Alert ID or resource name")
    case_alert_prio_cmd.add_argument("--priority", "-p", required=True, help="Priority (LOW, MEDIUM, HIGH, CRITICAL, INFO)")

    case_rec_cmd = case_sub.add_parser("recommend-alert", help="Generate or retrieve Gemini AI recommendation for a case alert")
    case_rec_cmd.add_argument("case_id", help="Case ID (e.g. 104185)")
    case_rec_cmd.add_argument("alert_id", help="Alert ID or resource name")
    case_rec_cmd.add_argument("--wait", action="store_true", default=True, help="Poll until completion (default: true)")
    case_rec_cmd.add_argument("--no-wait", action="store_false", dest="wait", help="Trigger asynchronously without waiting")
    case_rec_cmd.add_argument("--timeout", type=float, default=30.0, help="Polling timeout in seconds (default: 30)")

    case_rec_fetch_cmd = case_sub.add_parser("recommend-fetch", help="Fetch Gemini AI recommendation by recommendation ID")
    case_rec_fetch_cmd.add_argument("case_id", help="Case ID (e.g. 104185)")
    case_rec_fetch_cmd.add_argument("recommendation_id", help="Recommendation ID (UUID)")

    case_summary_cmd = case_sub.add_parser("summary", help="Retrieve or generate Gemini AI summary for a SOAR case")
    case_summary_cmd.add_argument("case_id", help="Case ID (e.g. 104655)")
    case_summary_cmd.add_argument("--wait", action="store_true", default=True, help="Poll until completion (default: true)")
    case_summary_cmd.add_argument("--no-wait", action="store_false", dest="wait", help="Fetch or initiate asynchronously without polling")
    case_summary_cmd.add_argument("--timeout", type=float, default=45.0, help="Polling timeout in seconds (default: 45)")

    rgen = case_sub.add_parser("remediation-generate", help="Ask the Remediation Agent for a plan for an alert")
    rgen.add_argument("alert_id", help="SIEM alert ID (de_<uuid>) or SOAR case alert identifier")
    rgen.add_argument("--wait", action="store_true", help="Poll until the plan is suggested or fails")
    rgen.add_argument("--timeout", type=float, default=900.0, help="Seconds to wait with --wait (default: 900)")
    rexec = case_sub.add_parser("remediation-execute", help="Run selected actions of a remediation plan")
    rexec.add_argument("plan_id", help="Plan ID")
    rexec.add_argument("action_ids", nargs="+", help="Action IDs from the plan")
    rexec.add_argument("--yes", action="store_true", help="Confirm running the actions")
    rexec.add_argument("--allow-rerun", action="store_true", help="Allow running a plan that already ran")
    radd = case_sub.add_parser("remediation-add", help="Add an analyst action to a plan and run it (cannot be removed)")
    radd.add_argument("plan_id", help="Plan ID")
    radd.add_argument("--integration", required=True, help="Integration identifier")
    radd.add_argument("--action", required=True, help="Action name")
    radd.add_argument("--entity", action="append", default=[], help="Target entity identifier (repeatable)")
    radd.add_argument("--param", action="append", default=[], help="Parameter as NAME=VALUE (repeatable)")
    radd.add_argument("--instance", help="Integration instance ID (needed if several are configured)")
    radd.add_argument("--reason", help="Why the action is added")
    radd.add_argument("--yes", action="store_true", help="Confirm adding and running the action")
    rexes = case_sub.add_parser("remediation-executions", help="Execution records of a plan's actions")
    rexes.add_argument("plan_id", help="Plan ID")
    rexes.add_argument("--action", dest="action_id", help="Only this action")
    rexes.add_argument("--all", action="store_true", help="Full history, not just the latest per action")
    for sub in (rgen, rexec, radd, rexes):
        sub.add_argument("--json", action="store_true", help="Print as JSON")

    case_plans_cmd = case_sub.add_parser("remediation-plans", help="List AI-generated agentic response / remediation plans")
    case_plans_cmd.add_argument("--case-id", help="Case ID to filter plans for (e.g. 108188)")
    case_plans_cmd.add_argument("--filter", help="Chronicle filter expression (e.g. 'caseId = 108188')")
    case_plans_cmd.add_argument("--page-size", type=int, default=50, help="Max number of plans to return")

    case_plan_cmd = case_sub.add_parser("remediation-plan", help="Get a specific AI-generated agentic response / remediation plan")
    case_plan_cmd.add_argument("plan_id", help="Remediation Plan ID (e.g. 45)")

    case_plan_actions_cmd = case_sub.add_parser(
        "remediation-actions",
        help="List every action in a remediation plan, with origin and integration-instance status",
    )
    case_plan_actions_cmd.add_argument("plan_id", help="Remediation Plan ID (e.g. 1000)")
    case_plan_actions_cmd.add_argument("--no-instance-status", action="store_false", dest="instance_status",
                                       help="Skip the integration-instance lookup")
    case_plan_actions_cmd.add_argument("--no-last-run", action="store_false", dest="last_run",
                                       help="Skip the latest-execution lookup")
    case_plan_actions_cmd.add_argument("--json", action="store_true", help="Output raw JSON")
    case_plan_actions_cmd.add_argument("--show-secrets", action="store_true",
                                       help="Print password/secret/token parameter values instead of masking them")

    case_response_plan_cmd = case_sub.add_parser("response-plan", help="Retrieve an agentic response plan by case ID or plan ID")
    case_response_plan_cmd.add_argument("identifier", help="Case ID or Plan ID")
    case_response_plan_cmd.add_argument("--is-plan-id", action="store_true", help="Treat identifier as Plan ID instead of Case ID")

    case_attach_cmd = case_sub.add_parser("attach-evidence", help="Batch attach evidence (detections, events) to a case")
    case_attach_cmd.add_argument("case_id", help="Case ID (e.g. 104185)")
    case_attach_cmd.add_argument("--detection-id", "-d", action="append", default=[], help="Detection ID to attach (repeatable)")
    case_attach_cmd.add_argument("--event-id", "-e", action="append", default=[], help="Event ID to attach (repeatable)")
    case_attach_cmd.add_argument("--type", default="EVIDENCE_TYPE_DETECTION", help="Default evidence type")

    case_detach_cmd = case_sub.add_parser("detach-evidence", help="Batch detach evidence from a case")
    case_detach_cmd.add_argument("case_id", help="Case ID (e.g. 104185)")
    case_detach_cmd.add_argument("--detection-id", "-d", action="append", default=[], help="Detection ID to detach (repeatable)")
    case_detach_cmd.add_argument("--event-id", "-e", action="append", default=[], help="Event ID to detach (repeatable)")
    case_detach_cmd.add_argument("--type", default="EVIDENCE_TYPE_DETECTION", help="Default evidence type")

    case_correlate_cmd = case_sub.add_parser("correlate-detections", help="Correlate case entities with silent/non-alerting detections in UDM")
    case_correlate_cmd.add_argument("case_id", help="Case ID (e.g. 104185)")
    case_correlate_cmd.add_argument("--lookback-hours", type=int, default=24, help="UDM search lookback in hours (default: 24)")
    case_correlate_cmd.add_argument("--attach", action="store_true", default=False, help="Natively attach non-alerting detections/events to case")
    case_correlate_cmd.add_argument("--comment", action="store_true", default=True, help="Post summary comment to Case Wall (default: True)")
    case_correlate_cmd.add_argument("--no-comment", action="store_false", dest="comment", help="Do not post Case Wall comment")
    case_correlate_cmd.add_argument("--max-events", type=int, default=1000, help="Max UDM events to scan (default: 1000)")
    case_correlate_cmd.add_argument("--format", "-f", choices=["table", "json", "markdown"], default="table", help="Output format (default: table)")


def add_alert_parser(subparsers):
    # Alert Investigate command
    alert_parser = subparsers.add_parser("alert", help="Investigate specific SecOps alert")
    alert_sub = alert_parser.add_subparsers(dest="alert_action", required=True)
    alert_show = alert_sub.add_parser("show", help="Show alert deep-dive details")
    alert_show.add_argument("alert_name", help="Alert resource name or identifier")
    alert_show.add_argument("--no-events", action="store_true",
                            help="Skip the detection's UDM events (one fewer API call)")
    alert_triage = alert_sub.add_parser(
        "triage", help="Start a Gemini Triage Agent investigation on an alert (cannot be cancelled)")
    alert_triage.add_argument("alert_id", help="SIEM alert ID (de_<uuid>) or SOAR case alert identifier")
    alert_triage.add_argument("--wait", action="store_true", help="Poll until the investigation finishes")
    alert_triage.add_argument("--timeout", type=float, default=900.0,
                              help="Seconds to wait with --wait (default: 900)")
    alert_triage.add_argument("--json", action="store_true", help="Print the result as JSON")
    alert_enrich_list = alert_sub.add_parser("enrichment-actions", help="List enrichment actions available for an alert")
    alert_enrich_list.add_argument("alert_id", help="SIEM alert ID (de_<uuid>) or SOAR case alert identifier")
    alert_enrich_list.add_argument("--json", action="store_true", help="Print the catalog as JSON")
    alert_enrich = alert_sub.add_parser("enrich", help="Run one enrichment action on an alert's entities")
    alert_enrich.add_argument("alert_id", help="SIEM alert ID (de_<uuid>) or SOAR case alert identifier")
    alert_enrich.add_argument("--integration", required=True, help="Integration identifier, e.g. Enrichment")
    alert_enrich.add_argument("--action", required=True, help="Action display name, e.g. Whois")
    alert_enrich.add_argument("--entity", action="append", default=[], help="Target entity identifier (repeatable)")
    alert_enrich.add_argument("--param", action="append", default=[], help="Parameter as NAME=VALUE (repeatable)")
    alert_enrich.add_argument("--yes", action="store_true", help="Confirm running the action")
    alert_enrich.add_argument("--json", action="store_true", help="Print the result as JSON, including result JSON")


def add_tina_parser(subparsers):
    # Gemini TINA Investigation command
    tina_cmd = subparsers.add_parser("tina", help="Gemini Triage & Investigation Agent (TINA) reports and steps")
    tina_sub = tina_cmd.add_subparsers(dest="tina_action", required=True)

    tina_list = tina_sub.add_parser("list", help="List Gemini TINA investigation reports")
    tina_list.add_argument("--limit", type=int, default=25, help="Maximum number of investigations to display (default: 25)")
    tina_list.add_argument("--filter", help="Filter expression (e.g. 'verdict = \"TRUE_POSITIVE\"')")
    tina_list.add_argument("--order-by", default="start_time desc", help="Sort order (default: 'start_time desc')")

    tina_get = tina_sub.add_parser("get", help="Retrieve detailed Gemini TINA investigation report")
    tina_get.add_argument("investigation_id", help="Investigation UUID or full resource path")


def run_case_cli(args):
    engine = make_engine()
    if args.case_action == "show":
        print(f"\n[CLI] Loading Case Workspace: {args.case_id}...")
        inv = engine.investigate_case(args.case_id)
        print(f"\n=======================================================")
        print(f" CASE {inv.case_id}: {inv.display_name}")
        print(f" Status: {inv.status.value} | Priority: {inv.priority.value} | Stage: {inv.stage}")
        print(f" Assignee: {inv.assignee or 'Unassigned'} | Created: {inv.create_time}")
        print(f"=======================================================")

        print(f"\n--- ALERTS ({len(inv.alerts)}) ---")
        for idx, a in enumerate(inv.alerts, 1):
            print(f" [{idx}] {a.display_name}")
            print(f"     ID: {a.identifier} | Priority: {a.priority} | Status: {a.status} | Events: {a.event_count}")
            print(f"     Name: {a.name}")

        print(f"\n--- INVOLVED ENTITIES ({len(inv.entities)}) ---")
        for idx, e in enumerate(inv.entities, 1):
            susp_flag = " [SUSPICIOUS]" if e.is_suspicious else ""
            print(f" [{idx}] ({e.entity_type or 'ENTITY'}) {e.identifier}{susp_flag}")
            if e.role:
                print(f"     Role: {e.role}")

        print(f"\n--- COMMENTS ({len(inv.comments)}) ---")
        for idx, c in enumerate(inv.comments, 1):
            print(f" [{idx}] {c.author_name or c.author or 'Unknown'} @ {c.create_time}:")
            print(f"     \"{c.comment}\"")

    elif args.case_action == "comment":
        print(f"\n[CLI] Adding comment to Case {args.case_id}...")
        res = engine.add_case_comment(args.case_id, args.text)
        print(f" [✓] Comment posted successfully.")
        print(f"     Resource: {res.name}")
        print(f"     Author  : {res.author_name or res.author}")
        print(f"     Time    : {res.create_time}")
        print(f"     Text    : \"{res.comment}\"")

    elif args.case_action == "search":
        print(f"\n[CLI] Searching Cases (query='{args.query}', limit={args.limit}, page={args.page})...")
        batch = engine.search_cases(
            query=args.query,
            priorities=args.priority,
            stages=args.stage,
            tags=args.tag,
            environments=args.environment,
            assigned_users=args.assignee,
            is_important=True if args.important else None,
            page_size=args.limit,
            page_number=args.page,
        )
        print(f"\n==========================================================================================")
        print(f" SOAR CASE SEARCH RESULTS (Total: {batch.total_count:,} | Returned: {len(batch.results)} | Page: {batch.page_number})")
        print(f"==========================================================================================")
        if not batch.results:
            print(" No cases found matching criteria.")
            return

        for idx, c in enumerate(batch.results, 1):
            prio_badge = f"[{c.priority.value}]"
            imp_badge = "★ " if c.is_important else ""
            time_str = c.create_time.strftime("%Y-%m-%d %H:%M:%S") if c.create_time else "N/A"
            print(f" {idx:2d}. {imp_badge}ID: {c.case_id:<8s} | {prio_badge:10s} | Stage: {c.stage:<14s} | Alerts: {c.alerts_count:2d} | Created: {time_str}")
            print(f"     Title   : {c.title}")
            if c.tags:
                print(f"     Tags    : {', '.join(c.tags)}")
            if c.user_assigned:
                print(f"     Assignee: {c.user_assigned}")
            print()

    elif args.case_action == "list":
        import json
        batch = engine.list_cases(
            status=args.status,
            environments=args.environment,
            priorities=args.priority,
            stages=args.stage,
            assignees=args.assignee,
            is_important=True if args.important else None,
            is_incident=True if args.incident else None,
            filter=args.filter,
            order_by=args.order_by,
            max_results=args.limit,
        )
        if args.json:
            out = {
                "total_count": batch.total_count,
                "returned_count": len(batch.cases),
                "next_page_token": batch.next_page_token,
                "provenance": batch.provenance,
                "cases": [
                    {
                        "case_id": c.case_id,
                        "display_name": c.display_name,
                        "status": c.raw_status,
                        "priority": c.raw_priority,
                        "stage": c.stage,
                        "environment": c.environment,
                        "assignee": c.assignee,
                        "alert_count": c.alert_count,
                        "is_important": c.is_important,
                        "is_incident": c.is_incident,
                        "create_time": c.create_time.isoformat() if c.create_time else None,
                        "update_time": c.update_time.isoformat() if c.update_time else None,
                    }
                    for c in batch.cases
                ],
            }
            print(json.dumps(out, indent=2, default=str))
            return
        print(f"\n[CLI] Listing Cases (filter='{batch.provenance.get('filter', '')}', limit={args.limit})...")
        print(f"\n==========================================================================================")
        print(f" SOAR CASE LIST (Total matching: {batch.total_count:,} | Returned: {len(batch.cases)} | Pages: {batch.provenance.get('pages_fetched')})")
        print(f"==========================================================================================")
        if not batch.cases:
            print(" No cases found matching criteria.")
            return
        for idx, c in enumerate(batch.cases, 1):
            imp_badge = "★ " if c.is_important else ""
            time_str = c.create_time.strftime("%Y-%m-%d %H:%M:%S") if c.create_time else "N/A"
            print(f" {idx:3d}. {imp_badge}ID: {c.case_id:<8s} | {c.raw_priority:<18s} | {c.raw_status:<7s} | Stage: {c.stage:<14s} | Alerts: {c.alert_count:3d} | Created: {time_str}")
            print(f"      Title   : {c.display_name}")
            print(f"      Env     : {c.environment}   Assignee: {c.assignee or '-'}")
        if batch.truncated:
            print(f"\n (More cases match; raise --limit to fetch beyond {len(batch.cases)}.)")

    elif args.case_action == "triage":
        print(f"\n[CLI] Triaging Case #{args.case_id} (summary={args.summary}, precedents={args.precedents})...")
        assessment = engine.triage_case(
            case_id=args.case_id,
            fetch_summary=args.summary,
            search_precedents=args.precedents,
            apply_stage_update=args.update_stage,
            post_comment=args.comment,
        )

        if getattr(args, "format", "table") == "json":
            import json
            out = {
                "case_id": assessment.case_id,
                "title": assessment.title,
                "priority": assessment.priority.value if hasattr(assessment.priority, "value") else str(assessment.priority),
                "status": assessment.status.value if hasattr(assessment.status, "value") else str(assessment.status),
                "stage": assessment.stage,
                "is_closed": assessment.is_closed,
                "is_novel": assessment.is_novel,
                "is_repeat": assessment.is_repeat,
                "prior_case_count": assessment.prior_case_count,
                "suggested_stage_transition": assessment.suggested_stage_transition,
                "alert_count": assessment.alert_count,
                "highest_alert_priority": assessment.highest_alert_priority,
                "suspicious_entities": assessment.suspicious_entities,
                "comment_count": assessment.comment_count,
                "latest_comment": assessment.latest_comment,
                "triage_verdict": assessment.triage_verdict.value,
                "triage_summary": assessment.triage_summary,
                "recommended_actions": assessment.recommended_actions,
                "suggested_agent_prompt": assessment.suggested_agent_prompt,
                "gemini_summary": assessment.gemini_summary.summary if assessment.gemini_summary else None,
                "precedent_notes": assessment.precedent_summary.precedent_notes if assessment.precedent_summary else [],
                "playbooks": [
                    {
                        "alert_id": pb.alert_id,
                        "alert_display_name": pb.alert_display_name,
                        "attached_playbook_name": pb.attached_playbook_name,
                        "status": pb.status,
                        "run_count": pb.run_count,
                    }
                    for pb in assessment.alert_playbook_statuses
                ],
                "timeline_events": [
                    {
                        "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
                        "event_type": ev.event_type,
                        "title": ev.title,
                        "description": ev.description,
                        "severity": ev.severity,
                    }
                    for ev in (assessment.timeline.events if assessment.timeline else [])
                ],
            }
            print(json.dumps(out, indent=2))
            return

        print(f"\n==========================================================================================")
        print(f" SOAR SINGLE CASE TRIAGE ASSESSMENT: Case #{assessment.case_id}")
        print(f"==========================================================================================")
        verdict_badge = f"[{assessment.triage_verdict.value}]"
        prio_badge = f"[{assessment.priority.value if hasattr(assessment.priority, 'value') else assessment.priority}]"
        status_badge = "[CLOSED]" if assessment.is_closed else "[OPEN]"
        print(f" Case ID     : #{assessment.case_id} | {status_badge} | Priority: {prio_badge} | Stage: {assessment.stage}")
        print(f" Title       : {assessment.title}")
        print(f" Verdict     : {verdict_badge} {assessment.triage_summary}")
        if assessment.suggested_stage_transition and assessment.suggested_stage_transition != assessment.stage:
            print(f" Stage Suggestion: Transition to '{assessment.suggested_stage_transition}'")

        if assessment.gemini_summary and assessment.gemini_summary.summary:
            print(f"\n Gemini AI Case Summary:")
            print(f"   {assessment.gemini_summary.summary}")

        if assessment.precedent_summary:
            print(f"\n Precedent & Pattern Analysis:")
            if assessment.precedent_summary.is_novel:
                print(f"   - Novel Detection: 0 prior occurrences with this title or entities.")
            else:
                for pnote in assessment.precedent_summary.precedent_notes:
                    print(f"   - {pnote}")

        if assessment.alert_playbook_statuses:
            print(f"\n Key Alerts & SOAR Playbook Status ({len(assessment.alert_playbook_statuses)}):")
            for idx, pb in enumerate(assessment.alert_playbook_statuses, 1):
                aname = pb.alert_display_name or pb.alert_id or "Alert"
                if pb.attached_playbook_name:
                    status_str = f"[{pb.status or 'PENDING'}]"
                    runs_str = f"({pb.run_count} runs)"
                    print(f"   {idx}. {aname} -> Playbook: '{pb.attached_playbook_name}' {status_str} {runs_str}")
                else:
                    print(f"   {idx}. {aname} -> Playbook: [NO PLAYBOOK ATTACHED]")

        if assessment.timeline and assessment.timeline.events:
            print(f"\n Incident & Case Timeline ({len(assessment.timeline.events)} events):")
            for idx, ev in enumerate(assessment.timeline.events, 1):
                t_str = ev.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC") if ev.timestamp else "N/A"
                print(f"   [{t_str}] [{ev.event_type:<12s}] {ev.title} - {ev.description}")

        if assessment.suspicious_entities:
            print(f"\n Flagged Entities: {', '.join(assessment.suspicious_entities)}")

        if assessment.recommended_actions:
            print(f"\n Recommended Analyst Actions:")
            for act in assessment.recommended_actions:
                print(f"   - {act}")

        if assessment.latest_comment:
            clean_note = assessment.latest_comment.splitlines()[0] if assessment.latest_comment else ""
            print(f"\n Latest Note : {clean_note}")

        if getattr(args, "generate_prompts", False):
            print(f"\n --- Suggested Antigravity Subagent Dispatch Prompt ---")
            for pline in assessment.suggested_agent_prompt.splitlines():
                print(f" | {pline}")
            print(f" ------------------------------------------------------")
        print()

    elif args.case_action == "timeline":
        print(f"\n[CLI] Generating Chronological Timeline for Case #{args.case_id}...")
        timeline = engine.get_case_timeline(case_id=args.case_id)

        if getattr(args, "format", "table") == "json":
            import json
            out = {
                "case_id": timeline.case_id,
                "event_count": len(timeline.events),
                "earliest_time": timeline.earliest_time.isoformat() if timeline.earliest_time else None,
                "latest_time": timeline.latest_time.isoformat() if timeline.latest_time else None,
                "events": [
                    {
                        "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
                        "event_type": ev.event_type,
                        "title": ev.title,
                        "description": ev.description,
                        "source_id": ev.source_id,
                        "severity": ev.severity,
                        "metadata": ev.metadata,
                    }
                    for ev in timeline.events
                ],
                "provenance": timeline.provenance,
            }
            print(json.dumps(out, indent=2))
            return

        print(f"\n==========================================================================================")
        print(f" CHRONOLOGICAL TIMELINE: Case #{timeline.case_id} ({len(timeline.events)} events)")
        print(f"==========================================================================================")
        if not timeline.events:
            print(" No timeline events recorded for this case.")
        else:
            for idx, ev in enumerate(timeline.events, 1):
                t_str = ev.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC") if ev.timestamp else "N/A"
                print(f" {idx:2d}. [{t_str}] [{ev.event_type:<12s}] {ev.title}")
                print(f"     {ev.description}")
                print()

    elif args.case_action in ("ai-investigate", "ai_investigate"):
        print(f"\n[CLI] Investigating Case #{args.case_id} with AI (dry_run={args.dry_run})...")
        res = engine.ai_investigate_case(
            case_id=args.case_id,
            hunt_lookback_days=args.lookback_days,
            hunt_receive_limit=args.limit,
            summary_timeout_sec=args.timeout,
            escalate_incident=args.escalate_incident,
            escalate_alert_priority=args.escalate_priority,
            post_comment=args.comment,
            dry_run=args.dry_run,
        )

        if getattr(args, "format", "table") == "json":
            import json
            out = {
                "case_id": res.case_id,
                "summary_state": res.summary_state,
                "summary_text": res.summary_text,
                "extracted_ips": res.extracted_ips,
                "extracted_users": res.extracted_users,
                "extracted_hashes": res.extracted_hashes,
                "hunt_results": res.hunt_results,
                "primary_alert_id": res.primary_alert_id,
                "incident_marked": res.incident_marked,
                "alert_escalated": res.alert_escalated,
                "comment_posted": res.comment_posted,
                "audit_comment": res.audit_comment,
                "dry_run": res.dry_run,
                "provenance": res.provenance,
            }
            print(json.dumps(out, indent=2))
            return

        print(f"\n==========================================================================================")
        print(f" AUTONOMOUS AI INVESTIGATION REPORT: Case #{res.case_id}")
        print(f"==========================================================================================")
        print(f" Gemini Summary State: {res.summary_state}")
        if res.summary_text:
            print(f" Threat Context      : {res.summary_text[:140]}...")
        print(f" Extracted IPs       : {', '.join(res.extracted_ips) or 'None'}")
        print(f" Extracted Users     : {', '.join(res.extracted_users) or 'None'}")
        print(f" Extracted Hashes    : {', '.join(res.extracted_hashes) or 'None'}")
        print(f" UDM Threat Hunt     : {len(res.hunt_results)} indicator(s) queried")
        for ioc, count in res.hunt_results.items():
            print(f"   - {ioc:<35s}: {count if count >= 0 else 'Error/No Access'} events")
        print(f" Escalations:")
        print(f"   - Incident Flag   : {res.incident_marked}")
        print(f"   - Alert Escalated : {res.alert_escalated}")
        print(f"   - Comment Posted  : {res.comment_posted}")
        print()

    elif args.case_action == "comments":
        print(f"\n[CLI] Retrieving Case Comments for Case #{args.case_id}...")
        comments = engine.list_case_comments(case_id=args.case_id)

        if getattr(args, "format", "table") == "json":
            import json
            out = [
                {
                    "name": c.name,
                    "author": c.author,
                    "author_name": c.author_name,
                    "created_time": c.create_time.isoformat() if c.create_time else None,
                    "comment": c.comment,
                    "is_deleted": c.is_deleted,
                }
                for c in comments
            ]
            print(json.dumps(out, indent=2))
            return

        print(f"\n==========================================================================================")
        print(f" CASE COMMENTS: Case #{args.case_id} ({len(comments)} comments)")
        print(f"==========================================================================================")
        if not comments:
            print(" No comments recorded on this case.")
        else:
            for idx, c in enumerate(comments, 1):
                t_str = c.create_time.strftime("%Y-%m-%d %H:%M:%S UTC") if c.create_time else "N/A"
                author_str = c.author_name or c.author or "Unknown"
                print(f" {idx:2d}. [{t_str}] Author: {author_str}")
                for line in c.comment.splitlines():
                    print(f"     {line}")
                print()

    elif args.case_action == "wall":
        print(f"\n[CLI] Retrieving SOAR Case Activity Wall for Case #{args.case_id} (limit={args.limit})...")
        wall_res = engine.get_case_wall(
            case_id=args.case_id,
            limit=args.limit,
            page_token=getattr(args, "page_token", None),
            activity_type=getattr(args, "type", None),
        )

        if getattr(args, "format", "table") == "json":
            import json
            out = {
                "case_id": wall_res.case_id,
                "record_count": wall_res.count,
                "total_size": wall_res.total_size,
                "next_page_token": wall_res.next_page_token,
                "records": [
                    {
                        "activity_id": r.activity_id,
                        "activity_type": r.activity_type,
                        "activity_kind": r.activity_kind,
                        "creator": r.creator_user_id,
                        "created_time": r.create_time.isoformat() if r.create_time else None,
                        "description": r.description,
                        "details": r.details,
                    }
                    for r in wall_res.records
                ],
                "provenance": wall_res.provenance,
            }
            print(json.dumps(out, indent=2))
            return

        print(f"\n==========================================================================================")
        print(f" SOAR CASE ACTIVITY WALL: Case #{wall_res.case_id} (Showing {wall_res.count} of {wall_res.total_size} total records)")
        print(f"==========================================================================================")
        if not wall_res.records:
            print(" No activity records found on the case wall.")
        else:
            for idx, r in enumerate(wall_res.records, 1):
                t_str = r.create_time.strftime("%Y-%m-%d %H:%M:%S UTC") if r.create_time else "N/A"
                user_str = f"by {r.creator_user_id}" if r.creator_user_id else ""
                print(f" {idx:2d}. [{t_str}] [{r.activity_type:<18s}] {r.activity_kind} {user_str}")
                print(f"     {r.description}")
                print()
        if wall_res.next_page_token:
            print(f" Next Page Token: {wall_res.next_page_token}")

    elif args.case_action in ("orchestrate-triage", "triage-batch"):
        cids = getattr(args, "case_id", None) or None
        print(f"\n[CLI] Orchestrating Case Triage (limit={args.limit}, open_only={not args.all_statuses}, explicit_cases={cids})...")
        batch = engine.orchestrate_case_triage(
            case_ids=cids,
            limit=args.limit,
            open_only=not args.all_statuses,
            query_text=args.query,
            priorities=args.priority,
            stages=args.stage,
            tags=args.tag,
            environments=args.environment,
            assigned_users=args.assignee,
            search_precedents=getattr(args, "precedents", True),
            fetch_summary=getattr(args, "summary", False),
        )

        if getattr(args, "format", "table") == "json":
            import json
            out = {
                "total_cases_analyzed": batch.total_cases_analyzed,
                "open_cases_count": batch.open_cases_count,
                "closed_cases_count": batch.closed_cases_count,
                "critical_high_count": batch.critical_high_count,
                "provenance": batch.provenance,
                "cases": [
                    {
                        "case_id": c.case_id,
                        "title": c.title,
                        "priority": c.priority.value if hasattr(c.priority, "value") else str(c.priority),
                        "status": c.status.value if hasattr(c.status, "value") else str(c.status),
                        "stage": c.stage,
                        "is_closed": c.is_closed,
                        "is_novel": c.is_novel,
                        "is_repeat": c.is_repeat,
                        "prior_case_count": c.prior_case_count,
                        "suggested_stage_transition": c.suggested_stage_transition,
                        "alert_count": c.alert_count,
                        "highest_alert_priority": c.highest_alert_priority,
                        "suspicious_entities": c.suspicious_entities,
                        "comment_count": c.comment_count,
                        "latest_comment": c.latest_comment,
                        "triage_verdict": c.triage_verdict.value,
                        "triage_summary": c.triage_summary,
                        "recommended_actions": c.recommended_actions,
                        "suggested_agent_prompt": c.suggested_agent_prompt,
                    }
                    for c in batch.results
                ],
            }
            print(json.dumps(out, indent=2))
            return

        print(f"\n==========================================================================================")
        print(f" SOAR CASE ORCHESTRATED TRIAGE (Analyzed: {batch.total_cases_analyzed} | Open: {batch.open_cases_count} | High Risk / Critical: {batch.critical_high_count})")
        print(f"==========================================================================================")
        if not batch.results:
            print(" No candidate cases found matching criteria.")
            return

        for idx, item in enumerate(batch.results, 1):
            verdict_badge = f"[{item.triage_verdict.value}]"
            prio_badge = f"[{item.priority.value}]"
            status_badge = "[CLOSED]" if item.is_closed else "[OPEN]"
            print(f" {idx:2d}. Case #{item.case_id} | {verdict_badge:28s} | {status_badge:8s} | Prio: {prio_badge:10s} | Alerts: {item.alert_count:2d}")
            print(f"     Title   : {item.title}")
            print(f"     Verdict : {item.triage_summary}")
            if item.precedent_summary and item.precedent_summary.precedent_notes:
                for pn in item.precedent_summary.precedent_notes[:2]:
                    print(f"     Preced. : {pn}")
            if item.suspicious_entities:
                print(f"     Entities: {', '.join(item.suspicious_entities)}")
            if item.recommended_actions:
                print(f"     Actions :")
                for act in item.recommended_actions:
                    print(f"       - {act}")
            if item.latest_comment:
                clean_comm = item.latest_comment.splitlines()[0] if item.latest_comment else ""
                print(f"     Note    : {clean_comm}")
            if getattr(args, "generate_prompts", False):
                print(f"\n     --- Suggested Antigravity Subagent Dispatch Prompt ---")
                for pline in item.suggested_agent_prompt.splitlines():
                    print(f"     | {pline}")
                print(f"     ------------------------------------------------------")
            print()

    elif args.case_action == "update":
        print(f"\n[CLI] Updating Case {args.case_id}...")
        res = engine.update_case(
            case_id=args.case_id,
            assignee=args.assignee,
            stage=args.stage,
            incident=args.incident,
            priority=args.priority,
        )
        print(f" [✓] Case updated successfully.")
        print(f"     Case ID : {res.case_id}")
        print(f"     Assignee: {res.assignee}")
        print(f"     Stage   : {res.stage}")
        print(f"     Incident: {res.incident}")
        print(f"     Priority: {res.priority}")

    elif args.case_action == "assign":
        print(f"\n[CLI] Assigning Case {args.case_id} to '{args.to}'...")
        res = engine.assign_case(case_id=args.case_id, assignee=args.to)
        print(f" [✓] Case assigned successfully.")
        print(f"     Case ID : {res.case_id}")
        print(f"     Assignee: {res.assignee}")

    elif args.case_action == "set-stage":
        print(f"\n[CLI] Updating Case {args.case_id} stage to '{args.stage}'...")
        res = engine.set_case_stage(case_id=args.case_id, stage=args.stage)
        print(f" [✓] Case stage updated successfully.")
        print(f"     Case ID : {res.case_id}")
        print(f"     Stage   : {res.stage}")

    elif args.case_action == "set-incident":
        action_label = "Marking as Incident" if args.incident else "Unmarking as Incident"
        print(f"\n[CLI] {action_label} for Case {args.case_id}...")
        res = engine.set_case_incident(case_id=args.case_id, incident=args.incident)
        print(f" [✓] Case incident status updated successfully.")
        print(f"     Case ID : {res.case_id}")
        print(f"     Incident: {res.incident}")

    elif args.case_action in ("close", "reopen"):
        import json as json_mod
        try:
            if args.case_action == "close":
                res = engine.close_cases(args.case_ids, reason=args.reason, root_cause=args.root_cause,
                                         comment=args.comment, confirm=args.yes)
            else:
                res = engine.reopen_cases(args.case_ids, comment=args.comment, confirm=args.yes)
        except ValueError as ex:
            print(f"Error: {ex}", file=sys.stderr)
            sys.exit(1)
        if args.json:
            print(json_mod.dumps(res.to_dict(), indent=2))
            return
        verb = "Closed" if res.action == "close" else "Reopened"
        print(f"{verb}: {', '.join(res.changed_case_ids) or 'none'}")
        if res.action == "close":
            print(f"Reason: {res.close_reason} | Root cause: {res.root_cause}")
        for cid, why in res.skipped.items():
            print(f"Skipped {cid}: {why}")
        for c in res.cases:
            alerts = ", ".join(f"{k}={v}" for k, v in sorted(c.alert_status_counts.items())) or "no alerts"
            print(f"  case {c.case_id}: {c.status} | assignee {c.assignee or '-'} | alerts {alerts}")
        for w in res.warnings:
            print(f"Warning: {w}", file=sys.stderr)

    elif args.case_action == "alert-close":
        try:
            res = engine.update_case_alert(case_id=args.case_id, alert_id=args.alert_id, status="CLOSE",
                                           close_reason=args.reason, root_cause=args.root_cause,
                                           comment=args.comment)
        except ValueError as ex:
            print(f"Error: {ex}", file=sys.stderr)
            sys.exit(1)
        print(f"Alert {res.alert_id} in case {res.case_id}: {res.status}")

    elif args.case_action == "alert-priority":
        print(f"\n[CLI] Updating Alert {args.alert_id} priority in Case {args.case_id} to '{args.priority}'...")
        res = engine.set_case_alert_priority(case_id=args.case_id, alert_id=args.alert_id, priority=args.priority)
        print(f" [✓] Case alert priority updated successfully.")
        print(f"     Case ID : {res.case_id}")
        print(f"     Alert ID: {res.alert_id}")
        print(f"     Priority: {res.priority}")

    elif args.case_action == "recommend-alert":
        print(f"\n[CLI] Requesting Gemini AI Recommendation for Alert {args.alert_id} in Case {args.case_id}...")
        if not args.wait:
            job = engine.create_case_alert_recommendation(case_id=args.case_id, alert_id=args.alert_id)
            print(f" [✓] Recommendation job initiated.")
            print(f"     Case ID          : {job.case_id}")
            print(f"     Alert ID         : {job.alert_id}")
            print(f"     Recommendation ID: {job.recommendation_id}")
            print(f"\nTo fetch later: secops case recommend-fetch {job.case_id} {job.recommendation_id}")
        else:
            rec = engine.get_case_alert_recommendation(
                case_id=args.case_id,
                alert_id=args.alert_id,
                timeout_sec=args.timeout,
            )
            print(f" [✓] Recommendation fetch complete.")
            print(f"     State            : {rec.state}")
            print(f"     Recommendation ID: {rec.recommendation_id}")
            if rec.recommendation:
                print(f"\n--- GEMINI AI RECOMMENDATION ---")
                print(rec.recommendation)
            if rec.status_message:
                print(f"     Status Message   : {rec.status_message}")
            if rec.marketplace_actions_triggered_manually:
                print(f"     Marketplace Actions Triggered: {', '.join(rec.marketplace_actions_triggered_manually)}")

    elif args.case_action == "recommend-fetch":
        print(f"\n[CLI] Fetching Gemini AI Recommendation {args.recommendation_id} for Case {args.case_id}...")
        rec = engine.fetch_case_alert_recommendation(case_id=args.case_id, recommendation_id=args.recommendation_id)
        print(f" [✓] Recommendation fetched successfully.")
        print(f"     State            : {rec.state}")
        print(f"     Recommendation ID: {rec.recommendation_id}")
        if rec.recommendation:
            print(f"\n--- GEMINI AI RECOMMENDATION ---")
            print(rec.recommendation)
        if rec.status_message:
            print(f"     Status Message   : {rec.status_message}")
        if rec.marketplace_actions_triggered_manually:
            print(f"     Marketplace Actions Triggered: {', '.join(rec.marketplace_actions_triggered_manually)}")

    elif args.case_action == "summary":
        print(f"\n[CLI] Retrieving Gemini AI Summary for Case {args.case_id}...")
        if args.wait:
            summary = engine.get_case_summary(case_id=args.case_id, timeout_sec=args.timeout)
        else:
            summary = engine.get_or_create_case_summary(case_id=args.case_id)

        print(f" [✓] Case summary status: {summary.state}")
        if summary.update_time:
            print(f"     Last Updated : {summary.update_time}")
        if summary.summary:
            print(f"\n--- CASE SUMMARY ---")
            print(summary.summary)
        if summary.reasons:
            print(f"\n--- KEY REASONS ({len(summary.reasons)}) ---")
            for idx, r in enumerate(summary.reasons, 1):
                print(f" [{idx}] {r}")
        if summary.next_steps:
            print(f"\n--- RECOMMENDED NEXT STEPS ({len(summary.next_steps)}) ---")
            for idx, s in enumerate(summary.next_steps, 1):
                print(f" [{idx}] {s}")

    elif args.case_action == "remediation-plans":
        print(f"\n[CLI] Listing Remediation Plans (case_id={args.case_id}, filter={args.filter})...")
        batch = engine.list_remediation_plans(
            case_id=args.case_id,
            filter=args.filter,
            page_size=args.page_size,
        )
        print(f" [✓] Retrieved {len(batch.plans)} plan(s) (total: {batch.total_size})")
        for idx, plan in enumerate(batch.plans, 1):
            print(f"\n--- PLAN [{idx}] ID: {plan.plan_id} ---")
            print(f"     State         : {plan.state}")
            print(f"     Alert Name    : {plan.alert_name}")
            print(f"     Case ID       : {plan.case_id}")
            print(f"     Trigger Type  : {plan.trigger_type}")
            print(f"     Use Case      : {plan.agent_classified_use_case}")
            if plan.planning_summary:
                print(f"     Summary       : {plan.planning_summary}")
            if plan.status_details:
                print(f"     Details       : {plan.status_details}")
        for w in batch.warnings:
            print(f"Warning: {w}", file=sys.stderr)

    elif args.case_action in ("remediation-generate", "remediation-execute", "remediation-add",
                              "remediation-executions"):
        _run_remediation_cli(engine, args)

    elif args.case_action == "remediation-plan":
        print(f"\n[CLI] Retrieving Remediation Plan {args.plan_id}...")
        plan = engine.get_remediation_plan(args.plan_id)
        print(f" [✓] Plan ID: {plan.plan_id}")
        print(f"     State         : {plan.state}")
        print(f"     Alert Name    : {plan.alert_name}")
        print(f"     Case ID       : {plan.case_id}")
        print(f"     Trigger Type  : {plan.trigger_type}")
        print(f"     Use Case      : {plan.agent_classified_use_case}")
        if plan.status_details:
            print(f"\n--- STATUS DETAILS ---")
            print(plan.status_details)
        if plan.planning_summary:
            print(f"\n--- PLANNING SUMMARY ---")
            print(plan.planning_summary)
        if plan.involved_entities:
            print(f"\n--- INVOLVED ENTITIES ({len(plan.involved_entities)}) ---")
            for ent in plan.involved_entities:
                print(f"     - {ent.get('entity_type')}: {ent.get('entity_identifier')}")
        if plan.actions:
            print(f"\n--- REMEDIATION ACTIONS ({len(plan.actions)}) ---")
            for a_idx, act in enumerate(plan.actions, 1):
                print(f" [{a_idx}] {act.display_name} (ID: {act.action_id}, Type: {act.type})")
                if act.integration_id:
                    print(f"       Integration : {act.integration_id}")
                if act.action_reasoning:
                    print(f"       Reasoning   : {act.action_reasoning}")

    elif args.case_action == "remediation-actions":
        batch = engine.list_remediation_plan_actions(args.plan_id, include_instance_status=args.instance_status,
                                                     include_last_execution=args.last_run)

        def _params(params):
            # REMa can propose credentials as parameters (e.g. a new user password).
            return params if args.show_secrets else _mask_secret_params(params)

        if args.json:
            import json
            from dataclasses import asdict

            rows = []
            for act in batch.actions:
                row = asdict(act)
                row.pop("raw", None)
                row["parameters"] = _params(act.parameters)
                row.update(status=act.status, final_risk_score=act.final_risk_score)
                rows.append(row)
            print(json.dumps(rows, indent=2, default=str))
            return
        print(f"\n=== REMEDIATION PLAN {batch.plan_id} ACTIONS ({len(batch.actions)}) ===")
        print(f"     State   : {batch.plan_state}")
        print(f"     Case ID : {batch.case_id}")
        print(f"     Alert   : {batch.alert_name or batch.alert_id}")
        if batch.status_details:
            print(f"     Details : {batch.status_details}")
        origin_badges = {"ACTION_INSTANCE_CREATOR_AI": "[AI]", "ACTION_INSTANCE_CREATOR_USER": "[ANALYST]"}
        for a_idx, act in enumerate(batch.actions, 1):
            origin = origin_badges.get(act.creator or "", f"[{act.creator or '?'}]")
            kind = "[GENERATED]" if act.type == "ACTION_ORIGIN_TYPE_GENERATED" else ""
            if not batch.instance_status_included:
                inst = ""
            elif act.instance_found is None:
                inst = "[NO INSTANCE REF]"
            elif not act.instance_found:
                inst = "[INSTANCE MISSING]"
            elif not act.instance_configured:
                inst = "[UNCONFIGURED]"
            else:
                inst = f"[CONFIGURED env={act.instance_environment}]"
            print(f"\n [{a_idx}] {act.display_name} ({act.integration_id}) {origin}{kind} {inst}".rstrip())
            print(f"       ID: {act.action_id} | status: {act.status or '-'} | risk: {act.final_risk_score or '-'}")
            targets = act.target_entity_details or act.target_entities
            if targets:
                names = [
                    f"{t.get('entity_type') + ':' if t.get('entity_type') else ''}"
                    f"{t.get('entity_identifier') or t.get('identifier')}"
                    for t in targets
                ]
                print(f"       Targets: {', '.join(names)}")
            if act.last_execution_state:
                state = act.last_execution_state.replace("REMEDIATION_ACTION_EXECUTION_STATE_", "")
                print(f"       Last run: {state}{' - ' + act.last_execution_message if act.last_execution_message else ''}")
            if act.parameters:
                print(f"       Params : {_params(act.parameters)}")
            if act.action_reasoning:
                print(f"       Why    : {act.action_reasoning}")
        print()

    elif args.case_action == "response-plan":
        print(f"\n[CLI] Retrieving Agentic Response Plan for {args.identifier}...")
        if args.is_plan_id:
            plan = engine.get_agentic_response_plan(plan_id=args.identifier)
        else:
            plan = engine.get_agentic_response_plan(case_id=args.identifier)

        if not plan:
            print(f" [!] No agentic response plan found for {args.identifier}.")
            return

        print(f" [✓] Response Plan ID: {plan.plan_id}")
        print(f"     State         : {plan.state}")
        print(f"     Alert Name    : {plan.alert_name}")
        print(f"     Case ID       : {plan.case_id}")
        print(f"     Trigger Type  : {plan.trigger_type}")
        print(f"     Use Case      : {plan.agent_classified_use_case}")
        if plan.status_details:
            print(f"\n--- STATUS DETAILS ---")
            print(plan.status_details)
        if plan.planning_summary:
            print(f"\n--- PLANNING SUMMARY ---")
            print(plan.planning_summary)
        if plan.involved_entities:
            print(f"\n--- INVOLVED ENTITIES ({len(plan.involved_entities)}) ---")
            for ent in plan.involved_entities:
                print(f"     - {ent.get('entity_type')}: {ent.get('entity_identifier')}")
        if plan.actions:
            print(f"\n--- REMEDIATION ACTIONS ({len(plan.actions)}) ---")
            for a_idx, act in enumerate(plan.actions, 1):
                print(f" [{a_idx}] {act.display_name} (ID: {act.action_id}, Type: {act.type})")
                if act.integration_id:
                    print(f"       Integration : {act.integration_id}")
                if act.action_reasoning:
                    print(f"       Reasoning   : {act.action_reasoning}")

    elif args.case_action == "attach-evidence":
        items = []
        for did in getattr(args, "detection_id", []):
            items.append({"evidenceId": did, "evidenceType": "EVIDENCE_TYPE_DETECTION"})
        for eid in getattr(args, "event_id", []):
            items.append({"evidenceId": eid, "evidenceType": "EVIDENCE_TYPE_EVENT"})
        if not items:
            print(" [!] No detection or event IDs provided via --detection-id or --event-id.")
            return
        print(f"\n[CLI] Attaching {len(items)} evidence item(s) to Case {args.case_id}...")
        res = engine.attach_case_evidence(case_id=args.case_id, evidence_items=items)
        print(f" [✓] Successfully attached {res.total_count} evidence item(s) to Case {res.case_id}.")
        for idx, it in enumerate(res.evidence_items, 1):
            print(f"     [{idx}] ({it.evidence_type}) {it.evidence_id}")

    elif args.case_action == "detach-evidence":
        items = []
        for did in getattr(args, "detection_id", []):
            items.append({"evidenceId": did, "evidenceType": "EVIDENCE_TYPE_DETECTION"})
        for eid in getattr(args, "event_id", []):
            items.append({"evidenceId": eid, "evidenceType": "EVIDENCE_TYPE_EVENT"})
        if not items:
            print(" [!] No detection or event IDs provided via --detection-id or --event-id.")
            return
        print(f"\n[CLI] Detaching {len(items)} evidence item(s) from Case {args.case_id}...")
        res = engine.detach_case_evidence(case_id=args.case_id, evidence_items=items)
        print(f" [✓] Successfully detached {res.total_count} evidence item(s) from Case {res.case_id}.")

    elif args.case_action == "correlate-detections":
        print(f"\n[CLI] Correlating Case {args.case_id} entities with UDM detections (Lookback: {args.lookback_hours}h)...")
        res = engine.correlate_silent_detections(
            case_id=args.case_id,
            lookback_hours=args.lookback_hours,
            attach_to_case=args.attach,
            post_wall_comment=args.comment,
            max_events=args.max_events,
        )
        if getattr(args, "format", "table") == "json":
            import json
            print(json.dumps({
                "case_id": res.case_id,
                "entities_searched": res.entities_searched,
                "detections_found": res.detections_found,
                "events_found": res.events_found,
                "attached_evidences": [
                    {"evidence_id": e.evidence_id, "evidence_type": e.evidence_type, "attach_time": e.attach_time}
                    for e in res.attached_evidences
                ],
                "comment_id": res.comment_id,
            }, indent=2))
        else:
            print(f"\n=======================================================")
            print(f" CASE {res.case_id} DETECTION CORRELATION")
            print(f" Entities Searched : {len(res.entities_searched)}")
            print(f" Detections Found  : {len(res.detections_found)}")
            print(f" Matching Events   : {len(res.events_found)}")
            print(f" Attached Evidence : {len(res.attached_evidences)}")
            if res.comment_id:
                print(f" Wall Comment ID   : {res.comment_id}")
            print(f"=======================================================")
            if res.detections_found:
                print("\n--- DETECTIONS FOUND ---")
                for idx, d in enumerate(res.detections_found, 1):
                    state_str = "[ALERTING]" if d.get("is_alerting") else "[SILENT/NON-ALERTING]"
                    print(f" [{idx}] {state_str} {d.get('rule_name')} (Rule ID: {d.get('rule_id')}, Severity: {d.get('severity', 'N/A')})")
            if res.attached_evidences:
                print(f"\n--- ATTACHED TO CASE ({len(res.attached_evidences)}) ---")
                for idx, e in enumerate(res.attached_evidences, 1):
                    print(f" [{idx}] ({e.evidence_type}) {e.evidence_id}")


def run_alert_cli(args):
    engine = make_engine()
    if args.alert_action == "show":
        print(f"\n[CLI] Investigating Alert: {args.alert_name}...")
        inv = engine.investigate_alert(args.alert_name, include_events=not args.no_events)
        print(f"\n=======================================================")
        print(f" ALERT: {inv.display_name}")
        print(f" Case ID: {inv.case_id} | Priority: {inv.priority} | Status: {inv.status}")
        print(f" Detection Time: {inv.detection_time} | Risk Score: {inv.risk_score}")
        print(f" Rule Name: {inv.rule_name} | Rule ID: {inv.rule_id or 'N/A'}")
        print(f"=======================================================")

        print(f"\n--- INVOLVED ENTITIES ({len(inv.entities)}) ---")
        for idx, e in enumerate(inv.entities, 1):
            susp_flag = " [SUSPICIOUS]" if e.is_suspicious else ""
            print(f" [{idx}] ({e.entity_type or 'ENTITY'}) {e.identifier}{susp_flag}")

        if not args.no_events:
            print(f"\n--- UDM EVENTS ({len(inv.associated_events)}) | SIEM alert: {inv.siem_alert_id or 'N/A'} ---")
            if inv.events_error:
                print(f"Warning: {inv.events_error}", file=sys.stderr)
            for idx, item in enumerate(inv.associated_events, 1):
                ev = item.get("event") or {}
                md = ev.get("metadata") or {}
                principal = (ev.get("principal") or {}).get("hostname") or (ev.get("principal") or {}).get("ip") or ""
                target = (ev.get("target") or {}).get("hostname") or ((ev.get("target") or {}).get("resource") or {}).get("name") or ""
                print(f" [{idx}] {md.get('eventTimestamp', '')} {md.get('eventType', '')} {md.get('logType', '')} "
                      f"label={item.get('label')} principal={principal or '-'} target={target or '-'}")
    elif args.alert_action == "enrichment-actions":
        import json as json_mod
        from dataclasses import asdict
        try:
            cat = engine.list_enrichment_actions(args.alert_id)
        except ValueError as ex:
            print(f"Error: {ex}", file=sys.stderr)
            sys.exit(1)
        if args.json:
            print(json_mod.dumps(asdict(cat), indent=2))
            return
        print(f"Enrichment actions for {cat.alert_id}: {len(cat.actions)}")
        for a in cat.actions:
            types = ", ".join(a.entity_types) if a.entity_types else "no entities"
            if a.entity_types and len(a.entity_types) > 6:
                types = f"{len(a.entity_types)} entity types"
            params = ", ".join(f"{p.name}{'*' if p.mandatory else ''}" for p in a.parameters) or "-"
            print(f"  {a.integration} / {a.display_name} | {types} | params: {params}")
    elif args.alert_action == "enrich":
        import json as json_mod
        params = {}
        for item in args.param:
            if "=" not in item:
                print(f"Error: --param must be NAME=VALUE, got {item!r}", file=sys.stderr)
                sys.exit(2)
            k, v = item.split("=", 1)
            params[k.strip()] = v
        try:
            res = engine.enrich_alert(args.alert_id, [{"integration": args.integration, "action": args.action,
                                                       "entities": args.entity, "parameters": params}],
                                      confirm=args.yes)
        except ValueError as ex:
            print(f"Error: {ex}", file=sys.stderr)
            sys.exit(1)
        if args.json:
            print(json_mod.dumps(res.to_dict(include_result_json=True), indent=2, default=str))
            return
        for r in res.results:
            target = f" on {r.entity_id}" if r.entity_id else ""
            print(f"{r.integration} / {r.action}{target}: {r.status} | {r.message}")
        for w in res.warnings:
            print(f"Warning: {w}", file=sys.stderr)
        if res.faulted:
            sys.exit(1)
    elif args.alert_action == "triage":
        import json as json_mod
        try:
            res = engine.trigger_investigation(args.alert_id, wait=args.wait, timeout_s=args.timeout)
        except (ValueError, RuntimeError) as ex:
            print(f"Error: {ex}", file=sys.stderr)
            sys.exit(1)
        if args.json:
            print(json_mod.dumps(res.to_dict(), indent=2))
            return
        inv = res.investigation
        print(f"Alert         : {res.alert_id}")
        print(f"Investigation : {inv.id}")
        print(f"Status        : {inv.status or 'N/A'}{' (timed out waiting)' if res.timed_out else ''}")
        if res.waited:
            print(f"Verdict       : {inv.verdict or 'N/A'} ({inv.confidence or 'N/A'})")
        if res.previous_investigation_id:
            print(f"Previous      : {res.previous_investigation_id} ({res.previous_verdict or 'no verdict'})")
        for w in res.warnings:
            print(f"Warning: {w}", file=sys.stderr)
        if not res.waited:
            print(f"Check progress with: secops tina get {inv.id}")


def run_tina_cli(args):
    engine = make_engine()
    action = getattr(args, "tina_action", None) or getattr(args, "siem_action", None)

    def _fmt_ts(val):
        if val is None:
            return "N/A"
        return val.isoformat() if hasattr(val, "isoformat") else str(val)

    if action in ("list", "tina-investigations", "tinas", "investigations"):
        limit = getattr(args, "limit", 25) or 25
        filt = getattr(args, "filter", None)
        order = getattr(args, "order_by", "start_time desc") or "start_time desc"
        print(f"\n[CLI] Retrieving Gemini TINA Investigation Reports (limit={limit})...")
        try:
            batch = engine.list_tina_investigations(page_size=limit, filter=filt, order_by=order)
            print(f"\n=== GEMINI TINA INVESTIGATIONS ({len(batch.investigations)} found) ===")
            if not batch.investigations:
                print("  No investigations found matching the criteria.")
                return

            for idx, inv in enumerate(batch.investigations, 1):
                conf_str = f" ({inv.confidence})" if inv.confidence else ""
                alerts_str = f" [Alerts: {', '.join(inv.alert_ids)}]" if inv.alert_ids else ""
                time_span = f"{_fmt_ts(inv.start_time)} to {_fmt_ts(inv.end_time)}"
                print(f"\n  [{idx}] ID: {inv.id}")
                print(f"      Display Name : {inv.display_name}")
                print(f"      Verdict      : {inv.verdict or 'N/A'}{conf_str}")
                print(f"      Status       : {inv.status or 'N/A'}")
                print(f"      Time Window  : {time_span}{alerts_str}")
                if inv.summary:
                    summary_first_line = inv.summary.strip().split("\n")[0][:120]
                    print(f"      Summary      : {summary_first_line}...")
            print()
        except Exception as e:
            print(f"Error retrieving investigations: {e}", file=sys.stderr)
            sys.exit(1)

    elif action in ("get", "tina-investigation", "tina", "investigation"):
        inv_id = getattr(args, "investigation_id", None)
        if not inv_id:
            print("Error: investigation_id is required", file=sys.stderr)
            sys.exit(1)

        print(f"\n[CLI] Retrieving Gemini TINA Investigation: {inv_id}...")
        try:
            inv = engine.get_tina_investigation(inv_id)
            print(f"\n=== GEMINI TINA INVESTIGATION: {inv.id} ===")
            print(f"  Name        : {inv.name}")
            print(f"  Display Name: {inv.display_name}")
            print(f"  Verdict     : {inv.verdict or 'N/A'}")
            print(f"  Confidence  : {inv.confidence or 'N/A'}")
            print(f"  Status      : {inv.status or 'N/A'}")
            print(f"  Trigger     : {inv.trigger_type or 'N/A'}")
            print(f"  Time Window : {_fmt_ts(inv.start_time)} to {_fmt_ts(inv.end_time)}")
            if inv.alert_ids:
                print(f"  Alert IDs   : {', '.join(inv.alert_ids)}")
            if inv.notebook:
                print(f"  Notebook    : {inv.notebook}")

            if inv.summary:
                print("\n--- Executive Summary ---")
                print(inv.summary)

            if inv.next_steps:
                print(f"\n--- Recommended Next Steps ({len(inv.next_steps)}) ---")
                for i, ns in enumerate(inv.next_steps, 1):
                    print(f"  {i}. [{ns.step_type}] {ns.title}")

            if inv.investigation_steps:
                print(f"\n--- Autonomous Investigation Steps ({len(inv.investigation_steps)}) ---")
                for i, step in enumerate(inv.investigation_steps, 1):
                    dur = f"{_fmt_ts(step.start_time)} to {_fmt_ts(step.end_time)}"
                    print(f"\n  [Step {i}] {step.description or step.name}")
                    print(f"    Interval : {dur}")
                    if step.analysis_summary:
                        print(f"    Summary  : {step.analysis_summary}")
                    if step.source_metadata and step.source_metadata.query_code:
                        print(f"    Query    : {step.source_metadata.query_code}")
                        if step.source_metadata.unique_results_count is not None:
                            print(f"    Results  : {step.source_metadata.unique_results_count} unique / {step.source_metadata.total_results_count} total")
            print()
        except Exception as e:
            print(f"Error retrieving investigation: {e}", file=sys.stderr)
            sys.exit(1)


def _run_remediation_cli(engine, args):
    import json as json_mod
    from dataclasses import asdict

    def emit(obj):
        print(json_mod.dumps(asdict(obj) if not isinstance(obj, list) else [asdict(o) for o in obj],
                             indent=2, default=str))

    try:
        if args.case_action == "remediation-generate":
            res = engine.generate_remediation_plan(args.alert_id, wait=args.wait, timeout_s=args.timeout)
            if args.json:
                emit(res)
                return
            p = res.plan
            print(f"Plan {p.plan_id} for {res.alert_id}: {p.state} ({'new' if res.started_new else 'existing'})")
            for a in p.actions:
                print(f"  [{a.action_id}] {a.integration_id} / {a.display_name}")
            warnings = res.warnings
        elif args.case_action == "remediation-executions":
            recs = engine.list_remediation_action_executions(args.plan_id, action_id=args.action_id,
                                                             include_all_executions=args.all)
            if args.json:
                emit(recs)
                return
            for r in recs:
                state = (r.state or "").replace("REMEDIATION_ACTION_EXECUTION_STATE_", "")
                print(f"  run {r.plan_execution_id} action {r.action_id}: {state} | {r.message or ''}")
            warnings = []
        else:
            if args.case_action == "remediation-execute":
                res = engine.execute_remediation_plan(args.plan_id, args.action_ids, confirm=args.yes,
                                                      allow_rerun=args.allow_rerun)
            else:
                params = {}
                for item in args.param:
                    if "=" not in item:
                        print(f"Error: --param must be NAME=VALUE, got {item!r}", file=sys.stderr)
                        sys.exit(2)
                    k, v = item.split("=", 1)
                    params[k.strip()] = v
                spec = {"integration": args.integration, "action": args.action, "entities": args.entity,
                        "parameters": params, "instance": args.instance, "reasoning": args.reason}
                res = engine.add_remediation_actions(args.plan_id, [spec], confirm=args.yes)
            if args.json:
                emit(res)
                return
            ex = res.execution
            if ex:
                print(f"Plan {res.plan_id} run: {ex.state} | actions {ex.actions_count} | failed {ex.failure_actions_count}")
            for a in res.added_actions:
                print(f"  added [{a.action_id}] {a.integration_id} / {a.display_name}")
            for r in res.action_executions:
                state = (r.state or "").replace("REMEDIATION_ACTION_EXECUTION_STATE_", "")
                print(f"  action {r.action_id}: {state} | {r.message or ''}")
            warnings = res.warnings
    except ValueError as ex:
        print(f"Error: {ex}", file=sys.stderr)
        sys.exit(1)
    for w in warnings:
        print(f"Warning: {w}", file=sys.stderr)
