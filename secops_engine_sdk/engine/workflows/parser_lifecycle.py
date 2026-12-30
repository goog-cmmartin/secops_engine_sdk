"""Parser lifecycle writes: create, copy, activate, deactivate, delete.

Behaviour verified live on gus-sdl (2026-12-30, CUSTOM_CSV_LOG and BRO_JSON):

- create returns an INACTIVE parser with ``validationStage: NEW``; validation runs
  asynchronously (about a second) and ends with a report whose verdict is PASS or FAIL.
  Invalid code is accepted at create time.
- activating during validation is unreliable, and activating a FAIL parser returns an
  opaque 400, so activation waits for validation and refuses FAIL unless forced.
- activating a parser deactivates the previously active custom parser (one active per
  log type).
- copy (prebuilt to custom) creates the copy ACTIVE immediately, with no validation report.
- deactivating the active custom parser makes the prebuilt parser active again at once.
- deactivating a parser that is not active returns 400 "Precondition check failed";
  deleting an ACTIVE parser needs ``force`` (else an opaque 400).
- list endpoints can omit parsers of log types without ingestion, so "previously
  active" is best effort; keep the IDs these methods return.
- ``validation_skipped=True`` gives stage VALIDATION_SKIPPED, which can be activated
  (needed for log types with no logs in the last 30 days).
"""

import base64
import time
from typing import Any, Callable, Dict, List, Optional, Sequence

from secops_engine_sdk.engine.domain import ParserWriteResult

PENDING_STAGES = ("NEW", "VALIDATING")
SKIPPED_WARNING = (
    "Validation against the last 30 days of logs was skipped (syntax is still checked). Google may "
    "deactivate a problematic parser or extension; test with sample logs first."
)
MAX_SAMPLE_LOGS = 50


def normalize_parser_id(parser_id: Any) -> str:
    """Returns the parser ID from an ID or ``.../parsers/<id>`` resource name."""
    if not isinstance(parser_id, (str, int)) or isinstance(parser_id, bool):
        raise ValueError(f"parser_id must be a string, got {parser_id!r}")
    pid = str(parser_id).strip()
    if "/parsers/" in pid:
        pid = pid.split("/parsers/", 1)[1]
    if not pid or "/" in pid or "@" in pid or any(c.isspace() for c in pid):
        raise ValueError(f"Invalid parser_id {parser_id!r}: pass the ID without a revision suffix.")
    return pid


def _require_log_type(log_type: Any) -> str:
    if not isinstance(log_type, str) or not log_type.strip() or log_type.strip() == "-":
        raise ValueError("log_type is required (a single log type, not '-').")
    return log_type.strip()


def _pid(raw: Dict[str, Any]) -> str:
    return str(raw.get("name", "")).rsplit("/", 1)[-1]


class ParserLifecycleWorkflow:
    """Parser writes with the safety checks described in the module docstring."""

    def __init__(
        self,
        adapter: Any,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        run_parser_workflow: Any = None,
    ):
        self.adapter = adapter
        self._sleep = sleep
        self._clock = clock
        self._run_parser_wf = run_parser_workflow

    # ------------------------------------------------------------------ helpers

    def _get(self, log_type: str, parser_id: str) -> Dict[str, Any]:
        res = self.adapter.get_parser(log_type, parser_id)
        if not isinstance(res, dict):
            raise RuntimeError(f"Unexpected get_parser response: {type(res).__name__}")
        return res

    def _list(self, log_type: str) -> List[Dict[str, Any]]:
        res = self.adapter.list_parsers(log_type=log_type, page_size=1000)
        items = res.get("parsers", []) if isinstance(res, dict) else []
        return [p for p in items if isinstance(p, dict)]

    def _validation(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        stage = raw.get("validationStage")
        report = raw.get("validationReport")
        verdict: Optional[str] = None
        errors: List[str] = []
        if report:
            rep = self.adapter.get_parser_validation_report(report)
            verdict = rep.get("verdict")
            errs = (rep.get("error") or {}).get("parsingErrors") if isinstance(rep.get("error"), dict) else None
            errors = [str(e) for e in errs] if isinstance(errs, list) else []
        return {"stage": stage, "verdict": verdict, "errors": errors, "report": report}

    def wait_for_validation(self, log_type: str, parser_id: str, timeout_s: float = 60.0,
                            poll_s: float = 1.0) -> Dict[str, Any]:
        """Polls until validation leaves NEW/VALIDATING; returns raw parser + validation."""
        deadline = self._clock() + max(0.0, timeout_s)
        while True:
            raw = self._get(log_type, parser_id)
            stage = raw.get("validationStage")
            if stage not in PENDING_STAGES:
                return {"raw": raw, **self._validation(raw), "timed_out": False}
            if self._clock() >= deadline:
                return {"raw": raw, "stage": stage, "verdict": None, "errors": [], "report": None, "timed_out": True}
            self._sleep(poll_s)

    def _result(self, action: str, log_type: str, parser_id: str, raw: Optional[Dict[str, Any]],
                validation: Optional[Dict[str, Any]] = None, **extra: Any) -> ParserWriteResult:
        raw = raw or {}
        validation = validation or {}
        return ParserWriteResult(
            action=action,
            log_type=log_type,
            parser_id=parser_id,
            parser_name=str(raw.get("name", "")),
            parser_type=str(raw.get("type", "")),
            state=raw.get("state"),
            validation_stage=validation.get("stage", raw.get("validationStage")),
            validation_verdict=validation.get("verdict"),
            validation_errors=list(validation.get("errors") or []),
            raw={k: v for k, v in raw.items() if k != "cbn"},
            **extra,
        )

    # ------------------------------------------------------------------ actions

    def create(
        self,
        log_type: str,
        parser_code: str,
        validated_on_empty_logs: bool = True,
        wait_for_validation: bool = True,
        timeout_s: float = 60.0,
        sample_logs: Optional[Sequence[str]] = None,
        validation_skipped: bool = False,
    ) -> ParserWriteResult:
        log_type = _require_log_type(log_type)
        if not isinstance(parser_code, str) or not parser_code.strip():
            raise ValueError("parser_code must be non-empty parser (CBN) text.")
        if sample_logs:
            logs = [s for s in sample_logs if isinstance(s, str) and s]
            if len(logs) > MAX_SAMPLE_LOGS:
                raise ValueError(f"At most {MAX_SAMPLE_LOGS} sample_logs are supported, got {len(logs)}.")
            if self._run_parser_wf is None:
                from secops_engine_sdk.engine.workflows.parser import RunParserWorkflow

                self._run_parser_wf = RunParserWorkflow(self.adapter)
            failures = []
            for sample in logs:
                run = self._run_parser_wf.execute(log_type=log_type, raw_log_text=sample, parser_cbn=parser_code)
                for entry in getattr(run, "entries", []) or []:
                    if not getattr(entry, "is_success", False):
                        failures.append(getattr(entry, "error_message", None) or "parse failed")
            if failures:
                raise ValueError(
                    f"Parser failed {len(failures)} of {len(logs)} sample log(s); not created. First error: {failures[0]}"
                )
        cbn_b64 = base64.b64encode(parser_code.encode("utf-8")).decode("ascii")
        extra: Dict[str, Any] = {"validation_skipped": True} if validation_skipped else {}
        created = self.adapter.create_parser(log_type, cbn_b64, validated_on_empty_logs=validated_on_empty_logs, **extra)
        pid = _pid(created)
        if not pid:
            raise RuntimeError(f"create_parser returned no parser name: {created!r}")
        warnings = ["Keep this parser ID: list endpoints can omit parsers of log types without ingestion."]
        if validation_skipped:
            warnings.append(SKIPPED_WARNING)
        if not wait_for_validation:
            return self._result("create", log_type, pid, created, warnings=warnings)
        try:
            v = self.wait_for_validation(log_type, pid, timeout_s=timeout_s)
        except Exception as ex:
            # Never lose the ID of something that now exists on the tenant.
            raise RuntimeError(f"Parser {pid} was created for {log_type}, but reading its validation failed: {ex}") from ex
        if v["timed_out"]:
            warnings.append(f"Validation still {v['stage']} after {timeout_s}s.")
        elif v["verdict"] == "FAIL" or v["stage"] == "FAILED":
            warnings.append("Validation FAILED: activation will be refused. See validation_errors.")
        return self._result("create", log_type, pid, v["raw"], v, warnings=warnings)

    def copy(self, log_type: str, parser_id: str, confirm_activation: bool = False) -> ParserWriteResult:
        log_type = _require_log_type(log_type)
        pid = normalize_parser_id(parser_id)
        if not confirm_activation:
            raise ValueError(
                "Copying a prebuilt parser creates the copy ACTIVE immediately (verified live), so it "
                "replaces the prebuilt parser for this log type. Pass confirm_activation=True to proceed; "
                "deactivate the copy to fall back to the prebuilt parser."
            )
        source = self._get(log_type, pid)
        if source.get("type") != "PREBUILT":
            raise ValueError(f"Parser {pid} is {source.get('type') or 'unknown'}; only PREBUILT parsers can be copied.")
        previous = [_pid(p) for p in self._list(log_type) if p.get("state") == "ACTIVE"]
        copied = self.adapter.copy_parser(log_type, pid)
        new_id = _pid(copied)
        if not new_id:
            raise RuntimeError(f"copy_parser returned no parser name: {copied!r}")
        return self._result(
            "copy", log_type, new_id, copied,
            previous_active_parser_ids=previous,
            warnings=[
                f"The copy is {copied.get('state') or 'ACTIVE'} and replaces prebuilt parser {pid} "
                "until it is deactivated.",
            ],
        )

    def activate(self, log_type: str, parser_id: str, force: bool = False, timeout_s: float = 60.0) -> ParserWriteResult:
        log_type = _require_log_type(log_type)
        pid = normalize_parser_id(parser_id)
        current = self._get(log_type, pid)
        if current.get("state") == "ACTIVE":
            return self._result("activate", log_type, pid, current, warnings=["Parser was already ACTIVE; no change."])
        v = self.wait_for_validation(log_type, pid, timeout_s=timeout_s)
        warnings: List[str] = []
        failed = v["verdict"] == "FAIL" or v["stage"] == "FAILED"
        if failed or v["timed_out"]:
            reason = "failed validation" if failed else f"is still {v['stage']} after {timeout_s}s"
            if not force:
                raise ValueError(f"Parser {pid} {reason}; not activated. Pass force=True to try anyway.")
            warnings.append(f"Forced activation of a parser that {reason}.")
        previous = [_pid(p) for p in self._list(log_type) if p.get("state") == "ACTIVE" and _pid(p) != pid]
        self.adapter.activate_parser(log_type, pid)
        after = self._get(log_type, pid)
        return self._result("activate", log_type, pid, after, v, previous_active_parser_ids=previous, warnings=warnings)

    def deactivate(self, log_type: str, parser_id: str, force: bool = False) -> ParserWriteResult:
        log_type = _require_log_type(log_type)
        pid = normalize_parser_id(parser_id)
        current = self._get(log_type, pid)
        if current.get("state") != "ACTIVE":
            raise ValueError(f"Parser {pid} is {current.get('state') or 'not ACTIVE'}; only an ACTIVE parser can be deactivated.")
        warnings: List[str] = []
        if current.get("type") == "PREBUILT":
            if not force:
                raise ValueError(
                    f"Parser {pid} is the Google prebuilt parser; deactivating it can leave {log_type} unparsed. "
                    "Pass force=True to proceed."
                )
            warnings.append("Deactivated a prebuilt parser; fallback behaviour for prebuilt parsers is unverified.")
        prebuilt = [_pid(p) for p in self._list(log_type) if p.get("type") == "PREBUILT" and _pid(p) != pid]
        if current.get("type") != "PREBUILT" and not prebuilt:
            if not force:
                raise ValueError(
                    f"No prebuilt parser found for {log_type}; after deactivation logs of this type are not "
                    "parsed. Pass force=True to proceed."
                )
            warnings.append(f"No prebuilt parser found for {log_type}: logs of this type are not parsed now.")
        self.adapter.deactivate_parser(log_type, pid)
        after = self._get(log_type, pid)
        fallback = None
        for candidate in prebuilt:
            if self._get(log_type, candidate).get("state") == "ACTIVE":
                fallback = candidate
                break
        if prebuilt and fallback is None:
            warnings.append("No prebuilt parser reports ACTIVE after deactivation; check the log type.")
        return self._result("deactivate", log_type, pid, after, fallback_parser_id=fallback, warnings=warnings)

    def delete(self, log_type: str, parser_id: str, force: bool = False) -> ParserWriteResult:
        log_type = _require_log_type(log_type)
        pid = normalize_parser_id(parser_id)
        current = self._get(log_type, pid)
        if current.get("type") == "PREBUILT":
            raise ValueError(f"Parser {pid} is a Google prebuilt parser; only CUSTOM parsers can be deleted.")
        active = current.get("state") == "ACTIVE"
        if active and not force:
            raise ValueError(f"Parser {pid} is ACTIVE; deactivate it first or pass force=True.")
        self.adapter.delete_parser(log_type, pid, force=active)
        result = self._result("delete", log_type, pid, current)
        result.state = None
        if active:
            result.warnings.append("Deleted an ACTIVE parser; check which parser now handles this log type.")
        return result
