"""CLI commands: proposal governance (list, show, approve, reject, abandon, mark-applied) and the headless fleet."""

import argparse
from dataclasses import asdict
import json
import logging
import signal
import sys
import threading
from typing import Any, Callable, Dict, Optional

from secops_engine_sdk.agents.core.approval_policy import ApprovalPolicyError
from secops_engine_sdk.agents.core.target_baseline import StaleTargetError

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_POLICY = 3
EXIT_CONFLICT = 4

PROPOSAL_STATUSES = ("OPEN", "MERGED", "REJECTED")


def add_proposals_parser(subparsers):
    proposals_parser = subparsers.add_parser(
        "proposals",
        help="Review and decide Gas Town change proposals (same checks as the web console)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Review and decide change proposals.\n\n"
            "Write commands (approve, reject, abandon, mark-applied) need an operator identity:\n"
            "  --operator <id>, else SECOPS_OPERATOR_ID, else the verified email of your\n"
            "  Application Default Credentials (gcloud auth application-default login).\n"
            "Agent handles (@name) are refused. approve requires --sha256 from `proposals show`."
        ),
    )
    sub = proposals_parser.add_subparsers(dest="proposals_action", required=True)

    p_list = sub.add_parser("list", help="List proposals")
    p_list.add_argument("--status", choices=PROPOSAL_STATUSES, type=str.upper, help="Filter by status")
    p_list.add_argument("--subsystem", help="Filter by subsystem")
    p_list.add_argument("--json", action="store_true", help="Output raw JSON")

    p_show = sub.add_parser("show", help="Show one proposal, including the content SHA-256 to approve")
    p_show.add_argument("proposal_id")
    p_show.add_argument("--json", action="store_true", help="Output raw JSON")

    def add_operator(p):
        p.add_argument("--operator", help="Operator identity (default: SECOPS_OPERATOR_ID, then verified ADC email)")
        p.add_argument("--json", action="store_true", help="Output raw JSON")

    p_approve = sub.add_parser("approve", help="Approve and merge a proposal (applies the change in SecOps)")
    p_approve.add_argument("proposal_id")
    p_approve.add_argument("--sha256", required=True, help="Content SHA-256 shown by `proposals show`")
    p_approve.add_argument("--note", help="Approval note")
    p_approve.add_argument("--override-preflight", action="store_true", help="Approve despite a failed preflight")
    p_approve.add_argument("--override-reason", help="Required with --override-preflight")
    add_operator(p_approve)

    p_reject = sub.add_parser("reject", help="Reject a proposal")
    p_reject.add_argument("proposal_id")
    p_reject.add_argument("--reason", required=True)
    add_operator(p_reject)

    p_abandon = sub.add_parser("abandon", help="Abandon an approved manual-apply proposal (nothing is changed)")
    p_abandon.add_argument("proposal_id")
    p_abandon.add_argument("--reason", required=True)
    add_operator(p_abandon)

    p_applied = sub.add_parser("mark-applied", help="Record that an approved manual-apply proposal was applied")
    p_applied.add_argument("proposal_id")
    p_applied.add_argument("--note", required=True, help="What was applied, and where")
    add_operator(p_applied)


def add_fleet_parser(subparsers):
    fleet_parser = subparsers.add_parser("fleet", help="Run the agent fleet without the web console")
    sub = fleet_parser.add_subparsers(dest="fleet_action", required=True)
    p_run = sub.add_parser(
        "run",
        help="Start the scheduler and agents headless; stop on SIGINT/SIGTERM",
    )
    p_run.add_argument("--duration", type=float, default=None,
                       help="Stop after this many seconds (default: run until interrupted)")


def _proposal_summary(p: Any) -> Dict[str, Any]:
    return {
        "id": p.id,
        "status": p.status,
        "apply_status": p.apply_status,
        "risk_level": p.risk_level,
        "required_tier": p.required_tier,
        "action_type": p.action_type,
        "target_resource_id": p.target_resource_id,
        "author": p.author,
        "title": p.title,
        "created_at": p.created_at,
    }


def _emit(data: Any, as_json: bool, text: Callable[[], None]) -> None:
    if as_json:
        print(json.dumps(data, indent=2, default=str))
    else:
        text()


def _fail(message: str, code: int, as_json: bool, detail: Optional[Dict[str, Any]] = None) -> int:
    if as_json:
        print(json.dumps({"error": message, **(detail or {})}, indent=2, default=str))
    else:
        print(f"Error: {message}", file=sys.stderr)
    return code


def _proposal_manager():
    from secops_engine_sdk.agents.core.proposal_manager import ProposalManager

    return ProposalManager()


def _run_list(args) -> int:
    proposals = _proposal_manager().list_proposals(status=args.status, subsystem=args.subsystem)
    rows = [_proposal_summary(p) for p in proposals]

    def text():
        if not rows:
            print("No proposals.")
            return
        print(f"{'ID':40} {'STATUS':9} {'APPLY':24} {'RISK':8} {'ACTION':28} TARGET")
        for r in rows:
            print(f"{r['id']:40} {r['status']:9} {(r['apply_status'] or '-'):24} {r['risk_level']:8} "
                  f"{r['action_type']:28} {r['target_resource_id']}")

    _emit(rows, args.json, text)
    return EXIT_OK


def _run_show(args) -> int:
    try:
        p = _proposal_manager().get_proposal(args.proposal_id)
    except FileNotFoundError:
        return _fail(f"Proposal '{args.proposal_id}' not found.", EXIT_USAGE, args.json)
    data = asdict(p)

    def text():
        print(f"Proposal      : {p.id}")
        print(f"Title         : {p.title}")
        print(f"Status        : {p.status}" + (f" / {p.apply_status}" if p.apply_status else ""))
        print(f"Author        : {p.author}  (subsystem: {p.subsystem})")
        print(f"Action        : {p.action_type} on {p.target_resource_id}")
        print(f"Risk / tier   : {p.risk_level} / {p.required_tier or '-'}")
        print(f"Issue         : {p.issue_id or '-'}")
        print(f"Preflight     : {json.dumps(asdict(p.preflight), default=str)}")
        print(f"Content SHA256: {p.content_sha256}")
        print("\nRationale:\n" + (p.rationale or "-"))
        print("\nProposed diff:\n" + (p.proposed_diff or "-"))
        print("\nMutation payload:\n" + json.dumps(p.mutation_payload, indent=2, default=str))
        if p.status == "OPEN":
            print(f"\nTo approve exactly this content: secops proposals approve {p.id} --sha256 {p.content_sha256}")

    _emit(data, args.json, text)
    return EXIT_OK


def _run_decision(args) -> int:
    from secops_engine_sdk.agents.runtime import SecOpsRuntime
    from secops_engine_sdk.agents.runtime.identity import OperatorIdentityError, resolve_cli_operator
    from secops_engine_sdk.agents.runtime.proposals import (
        AppliedNotRecordedError,
        DigestRequiredError,
        MutationFailedError,
        ProposalService,
    )

    try:
        identity = resolve_cli_operator(args.operator)
    except OperatorIdentityError as exc:
        return _fail(str(exc), EXIT_USAGE, args.json)

    service = ProposalService(SecOpsRuntime.build())
    action = args.proposals_action
    try:
        if action == "approve":
            if args.override_preflight and not (args.override_reason or "").strip():
                return _fail("--override-preflight requires --override-reason.", EXIT_USAGE, args.json)
            outcome = service.approve(
                proposal_id=args.proposal_id,
                approver=identity.operator_id,
                expected_content_sha256=args.sha256,
                approval_note=args.note,
                override_preflight=args.override_preflight,
                override_reason=args.override_reason,
                identity_source=identity.label,
            )
            result: Dict[str, Any] = asdict(outcome.result)
            message = (
                "Approved; apply it manually in SecOps, then run `secops proposals mark-applied`."
                if outcome.manual else f"Merged (commit {outcome.result.commit_hash or 'HEAD'})."
            )
        elif action == "reject":
            service.reject(args.proposal_id, identity.operator_id, args.reason, identity_source=identity.label)
            result = {"status": "REJECTED", "proposal_id": args.proposal_id, "reason": args.reason}
            message = "Rejected."
        elif action == "abandon":
            p = service.abandon(args.proposal_id, identity.operator_id, args.reason, identity_source=identity.label)
            result = {"proposal_id": p.id, "apply_status": p.apply_status, "abandoned_by": p.abandoned_by}
            message = "Abandoned; nothing was changed in SecOps."
        else:
            p = service.mark_applied(args.proposal_id, identity.operator_id, args.note, identity_source=identity.label)
            result = {"proposal_id": p.id, "apply_status": p.apply_status, "applied_by": p.applied_by}
            message = "Recorded as applied; the next patrol will verify it."
    except FileNotFoundError:
        return _fail(f"Proposal '{args.proposal_id}' not found.", EXIT_USAGE, args.json)
    except DigestRequiredError as exc:
        return _fail(str(exc), EXIT_USAGE, args.json, exc.to_dict())
    except ApprovalPolicyError as exc:
        return _fail(str(exc), EXIT_POLICY, args.json, exc.to_dict())
    except StaleTargetError as exc:
        return _fail(str(exc), EXIT_CONFLICT, args.json, exc.to_dict())
    except ValueError as exc:
        return _fail(str(exc), EXIT_CONFLICT, args.json)
    except AppliedNotRecordedError as exc:
        return _fail(f"{exc} The change WAS applied in SecOps; do not retry.", EXIT_ERROR, args.json, exc.to_dict())
    except MutationFailedError as exc:
        return _fail(str(exc), EXIT_ERROR, args.json, exc.to_dict())

    result["operator"] = identity.operator_id
    result["operator_source"] = identity.label
    _emit(result, args.json, lambda: print(f"{message}\nOperator: {identity.operator_id} ({identity.label})"))
    return EXIT_OK


def run_proposals_cli(args):
    if args.proposals_action == "list":
        code = _run_list(args)
    elif args.proposals_action == "show":
        code = _run_show(args)
    else:
        code = _run_decision(args)
    if code:
        sys.exit(code)


def run_fleet_cli(args, runtime_factory: Optional[Callable[[], Any]] = None,
                  stop_event: Optional[threading.Event] = None):
    """Runs the fleet headless until SIGINT/SIGTERM or --duration.

    The scheduler is asyncio-based (it creates its worker task on the running
    loop, as it does under the web console), so the fleet runs inside
    ``asyncio.run``. ``stop_event`` lets tests or embedding code end the run.
    """
    import asyncio

    from secops_engine_sdk.agents.runtime import SecOpsRuntime

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s",
                        stream=sys.stderr)
    log = logging.getLogger("secops_engine_sdk.fleet")
    runtime = (runtime_factory or SecOpsRuntime.build)()
    runtime.prepare()
    external_stop = stop_event or threading.Event()

    async def _run() -> None:
        loop = asyncio.get_running_loop()
        stop = asyncio.Event()
        installed = []
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    loop.add_signal_handler(sig, stop.set)
                    installed.append(sig)
                except (NotImplementedError, RuntimeError):  # non-POSIX loops
                    pass

        async def _watch_external() -> None:
            await loop.run_in_executor(None, external_stop.wait)
            stop.set()

        watcher = asyncio.ensure_future(_watch_external())
        log.info("Starting fleet: %d agents, engine connected: %s, state: %s",
                 len(runtime.fleet), runtime.engine_connected, runtime.state_root)
        runtime.start()
        try:
            try:
                await asyncio.wait_for(stop.wait(), timeout=args.duration)
            except asyncio.TimeoutError:
                pass
        finally:
            log.info("Stopping fleet.")
            runtime.stop()
            external_stop.set()  # release the watcher thread
            await watcher
            for sig in installed:
                loop.remove_signal_handler(sig)
            # Let cancelled scheduler tasks finish unwinding before the loop closes.
            await asyncio.sleep(0)

    asyncio.run(_run())
