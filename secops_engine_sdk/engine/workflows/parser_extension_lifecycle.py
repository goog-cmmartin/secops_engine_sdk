"""Parser extension writes: create, activate, delete.

Behaviour verified live on gus-sdl (2026-12-30, CS_EDR and CUSTOM_CSV_LOG):

- create returns state NEW; validation runs asynchronously against up to 10,000 logs of
  the log type from the last 30 days: NEW -> VALIDATING -> VALIDATED (verdict PASS) or
  REJECTED. A log type with no logs in 30 days is REJECTED ("No sample logs exist for this
  log type in the last 30 days.") unless ``validation_skipped`` is set, which gives
  VALIDATION_SKIPPED (syntax still checked).
- snippets using the JavaScript ``code`` filter are refused at create ("parsers utilizing
  the 'code' filter are currently not supported") although ``:runParser`` accepts them,
  so they are refused here before any call.
- ``:activate`` is required to go LIVE (``lastLiveTime`` is set when validation ends,
  but the state stays VALIDATED / VALIDATION_SKIPPED). Activation makes the previously
  LIVE extension ARCHIVED (one LIVE extension per log type).
- creating an extension does not touch a LIVE one, but supersedes a non-live draft
  (a REJECTED draft was removed; a VALIDATION_SKIPPED draft became ARCHIVED).
- activating a REJECTED or an ARCHIVED extension returns an opaque 400 (no rollback by
  re-activation: recreate instead). Archived extensions are hidden from list.
- there is no ``:deactivate``; a LIVE extension is removed with a plain DELETE.
- report error messages are only readable via the error collections
  (``.../parsingErrors``, ``.../validationErrors``).
"""

import base64
import re
import time
from typing import Any, Callable, Dict, List, Optional, Sequence

from secops_engine_sdk.engine.domain import ParserExtensionWriteResult
from secops_engine_sdk.engine.workflows.parser_lifecycle import SKIPPED_WARNING, _require_log_type

PENDING_STATES = ("NEW", "VALIDATING")
ACTIVATABLE_STATES = ("VALIDATED", "VALIDATION_SKIPPED")
TERMINAL_FAILED_STATES = ("REJECTED", "INTERNAL_ERROR")
MAX_SAMPLE_LOGS = 50
NO_LOGS_MESSAGE = "No sample logs exist"

# A CBN `code { "javascript" => ... }` filter block (comments stripped first).
_CODE_FILTER_RE = re.compile(r"(?m)^\s*code\s*\{")
_COMMENT_RE = re.compile(r"(?m)^\s*#.*$")


def normalize_extension_id(extension_id: Any) -> str:
    """Returns the extension ID from an ID or ``.../parserExtensions/<id>`` resource name."""
    if not isinstance(extension_id, str):
        raise ValueError(f"extension_id must be a string, got {extension_id!r}")
    xid = extension_id.strip()
    if "/parserExtensions/" in xid:
        xid = xid.split("/parserExtensions/", 1)[1]
    if not xid or "/" in xid or any(c.isspace() for c in xid):
        raise ValueError(f"Invalid extension_id {extension_id!r}")
    return xid


def uses_code_filter(snippet: str) -> bool:
    """True if the snippet contains a JavaScript ``code`` filter block."""
    return bool(_CODE_FILTER_RE.search(_COMMENT_RE.sub("", snippet or "")))


def _xid(raw: Dict[str, Any]) -> str:
    return str(raw.get("name", "")).rsplit("/", 1)[-1]


class ParserExtensionLifecycleWorkflow:
    """Parser extension writes with the safety checks in the module docstring."""

    def __init__(
        self,
        adapter: Any,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.adapter = adapter
        self._sleep = sleep
        self._clock = clock

    # ------------------------------------------------------------------ helpers

    def _get(self, log_type: str, extension_id: str) -> Dict[str, Any]:
        res = self.adapter.get_parser_extension(log_type, extension_id)
        if not isinstance(res, dict):
            raise RuntimeError(f"Unexpected get_parser_extension response: {type(res).__name__}")
        return res

    def _listed(self, log_type: str) -> List[Dict[str, Any]]:
        res = self.adapter.list_parser_extensions(log_type=log_type, page_size=1000)
        items = res.get("parserExtensions", []) if isinstance(res, dict) else []
        return [x for x in items if isinstance(x, dict)]

    def _live_ids(self, log_type: str, exclude: Optional[str] = None) -> List[str]:
        return [_xid(x) for x in self._listed(log_type) if x.get("state") == "LIVE" and _xid(x) != exclude]

    def _active_parser_cbn(self, log_type: str) -> Optional[str]:
        res = self.adapter.list_parsers(log_type=log_type, page_size=1000)
        items = [p for p in (res.get("parsers", []) if isinstance(res, dict) else []) if isinstance(p, dict)]
        active = [p for p in items if p.get("state") == "ACTIVE"]
        active.sort(key=lambda p: 0 if p.get("type") == "CUSTOM" else 1)  # a custom override wins
        if not active:
            return None
        parser = self.adapter.get_parser(log_type, _xid(active[0]))
        return parser.get("cbn") if isinstance(parser, dict) else None

    def _errors(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        verdict = None
        messages: List[str] = []
        for key in ("validationReport", "extensionValidationReport"):
            name = raw.get(key)
            if not name:
                continue
            if key == "validationReport":
                rep = self.adapter.get_parser_validation_report(name)
                verdict = rep.get("verdict")
                has_errors = bool((rep.get("error") or {}).get("parsingErrors")) if isinstance(rep.get("error"), dict) else False
            else:
                has_errors = raw.get("state") in TERMINAL_FAILED_STATES
            if has_errors:
                for err in self.adapter.list_validation_report_errors(name):
                    msg = (err.get("error") or {}).get("message") if isinstance(err.get("error"), dict) else None
                    if msg and msg not in messages:
                        messages.append(str(msg))
        return {"verdict": verdict, "errors": messages}

    def wait_for_validation(self, log_type: str, extension_id: str, timeout_s: float = 180.0,
                            poll_s: float = 3.0) -> Dict[str, Any]:
        deadline = self._clock() + max(0.0, timeout_s)
        while True:
            raw = self._get(log_type, extension_id)
            if raw.get("state") not in PENDING_STATES:
                return {"raw": raw, "timed_out": False}
            if self._clock() >= deadline:
                return {"raw": raw, "timed_out": True}
            self._sleep(poll_s)

    def _result(self, action: str, log_type: str, extension_id: str, raw: Optional[Dict[str, Any]],
                **extra: Any) -> ParserExtensionWriteResult:
        raw = raw or {}
        return ParserExtensionWriteResult(
            action=action,
            log_type=log_type,
            extension_id=extension_id,
            extension_name=str(raw.get("name", "")),
            state=raw.get("state"),
            validation_skipped=bool(raw.get("validationSkipped", False)),
            raw={k: v for k, v in raw.items() if k not in ("log", "cbnSnippet")},
            **extra,
        )

    def _failure_warnings(self, errors: List[str], skipped: bool) -> List[str]:
        out = ["Extension was REJECTED by server validation; activation will be refused."]
        if not skipped and any(NO_LOGS_MESSAGE in e for e in errors):
            out.append("The log type has no logs in the last 30 days: recreate with validation_skipped=True.")
        return out

    # ------------------------------------------------------------------ actions

    def create(
        self,
        log_type: str,
        cbn_snippet: str,
        sample_log: str,
        extra_sample_logs: Optional[Sequence[str]] = None,
        validation_skipped: bool = False,
        dry_run: bool = True,
        wait_for_validation: bool = True,
        timeout_s: float = 180.0,
        force: bool = False,
        dry_run_parser_id: Optional[str] = None,
    ) -> ParserExtensionWriteResult:
        log_type = _require_log_type(log_type)
        if not isinstance(cbn_snippet, str) or not cbn_snippet.strip():
            raise ValueError("cbn_snippet must be non-empty parser (CBN) snippet text.")
        if not isinstance(sample_log, str) or not sample_log.strip():
            raise ValueError("sample_log is required: one raw log of this log type the snippet applies to.")
        if uses_code_filter(cbn_snippet):
            raise ValueError(
                "The snippet uses the JavaScript 'code' filter, which the server refuses for parser extensions "
                "('parsers utilizing the 'code' filter are currently not supported'; possibly not enabled on "
                "this tenant). Use native parser syntax."
            )
        samples = [sample_log] + [s for s in (extra_sample_logs or []) if isinstance(s, str) and s]
        if len(samples) > MAX_SAMPLE_LOGS:
            raise ValueError(f"At most {MAX_SAMPLE_LOGS} sample logs are supported, got {len(samples)}.")
        snippet_b64 = base64.b64encode(cbn_snippet.encode("utf-8")).decode("ascii")
        warnings: List[str] = []
        dry_results: List[Dict[str, Any]] = []
        if dry_run:
            if dry_run_parser_id:
                from secops_engine_sdk.engine.workflows.parser_lifecycle import normalize_parser_id

                chosen = self.adapter.get_parser(log_type, normalize_parser_id(dry_run_parser_id))
                parser_cbn = chosen.get("cbn") if isinstance(chosen, dict) else None
            else:
                parser_cbn = self._active_parser_cbn(log_type)
            if not parser_cbn:
                if not force:
                    raise ValueError(f"No active parser found for {log_type} to dry-run against (listing can omit "
                                     "parsers of log types without ingestion). Pass dry_run_parser_id, "
                                     "force=True or dry_run=False.")
                warnings.append("Dry run skipped: no active parser found for the log type.")
            else:
                res = self.adapter.run_parser_batch(log_type, parser_cbn, samples, extension_cbn_b64=snippet_b64)
                failures = 0
                results = list(res.get("runParserResults", []) or [])
                # A missing result counts as a failure (no silent pass).
                results += [{"error": "no result returned"}] * max(0, len(samples) - len(results))
                for sample, item in zip(samples, results[: len(samples)], strict=True):
                    events = ((item.get("parsedEvents") or {}).get("events") or []) if isinstance(item, dict) else []
                    err = item.get("error") if isinstance(item, dict) else None
                    ok = bool(events) and not err
                    failures += 0 if ok else 1
                    dry_results.append({"ok": ok, "events": len(events), "error": err,
                                        "additional": (events[0].get("event") or {}).get("additional") if events else None,
                                        "log_preview": sample[:120]})
                if failures and not force:
                    raise ValueError(f"Dry run failed for {failures} of {len(samples)} sample log(s); not created. "
                                     "Pass force=True to create anyway.")
                if failures:
                    warnings.append(f"Dry run failed for {failures} sample log(s); created because force=True.")
        listed = self._listed(log_type)
        live_before = [_xid(x) for x in listed if x.get("state") == "LIVE"]
        drafts = [_xid(x) for x in listed if x.get("state") != "LIVE"]
        if drafts:
            warnings.append(f"Creating supersedes the non-live draft extension {', '.join(drafts)} "
                            "(observed: a REJECTED draft is removed, a validated one becomes ARCHIVED).")
        created = self.adapter.create_parser_extension(log_type, base64.b64encode(sample_log.encode("utf-8")).decode("ascii"),
                                                      snippet_b64, validation_skipped=validation_skipped)
        xid = _xid(created)
        if not xid:
            raise RuntimeError(f"create_parser_extension returned no name: {created!r}")
        try:
            return self._after_create(log_type, xid, created, validation_skipped, wait_for_validation, timeout_s,
                                      warnings, dry_results, live_before)
        except Exception as ex:
            # Never lose the ID of something that now exists on the tenant.
            raise RuntimeError(f"Parser extension {xid} was created for {log_type}, but reading its status "
                               f"failed: {ex}") from ex

    def _after_create(self, log_type: str, xid: str, created: Dict[str, Any], validation_skipped: bool,
                      wait_for_validation: bool, timeout_s: float, warnings: List[str],
                      dry_results: List[Dict[str, Any]], live_before: List[str]) -> ParserExtensionWriteResult:
        if validation_skipped:
            warnings.append(SKIPPED_WARNING)
        if live_before:
            warnings.append(f"Activating this extension will archive the LIVE extension {', '.join(live_before)}.")
        if not wait_for_validation:
            return self._result("create", log_type, xid, created, dry_run_results=dry_results,
                                live_extension_ids=live_before, warnings=warnings)
        w = self.wait_for_validation(log_type, xid, timeout_s=timeout_s)
        raw = w["raw"]
        info = self._errors(raw) if raw.get("state") in TERMINAL_FAILED_STATES or raw.get("validationReport") else {"verdict": None, "errors": []}
        if w["timed_out"]:
            warnings.append(f"Validation still {raw.get('state')} after {timeout_s}s.")
        elif raw.get("state") in TERMINAL_FAILED_STATES:
            warnings.extend(self._failure_warnings(info["errors"], validation_skipped))
        return self._result("create", log_type, xid, raw, validation_verdict=info["verdict"],
                            validation_errors=info["errors"], dry_run_results=dry_results,
                            live_extension_ids=live_before, warnings=warnings)

    def activate(self, log_type: str, extension_id: str, force: bool = False,
                 timeout_s: float = 180.0) -> ParserExtensionWriteResult:
        log_type = _require_log_type(log_type)
        xid = normalize_extension_id(extension_id)
        current = self._get(log_type, xid)
        if current.get("state") == "LIVE":
            return self._result("activate", log_type, xid, current, warnings=["Extension was already LIVE; no change."])
        w = self.wait_for_validation(log_type, xid, timeout_s=timeout_s)
        raw = w["raw"]
        state = raw.get("state")
        warnings: List[str] = []
        info: Dict[str, Any] = {"verdict": None, "errors": []}
        if state == "ARCHIVED":
            raise ValueError(f"Extension {xid} is ARCHIVED; the server refuses to re-activate archived extensions. "
                             "Recreate it with create_parser_extension.")
        if state in TERMINAL_FAILED_STATES or w["timed_out"] or state not in ACTIVATABLE_STATES:
            if state in TERMINAL_FAILED_STATES:
                info = self._errors(raw)
            reason = f"is {state}" + (f" ({'; '.join(info['errors'])})" if info["errors"] else "")
            if not force:
                raise ValueError(f"Extension {xid} {reason}; not activated. Pass force=True to try anyway.")
            warnings.append(f"Forced activation of an extension that {reason}.")
        live_before = self._live_ids(log_type, exclude=xid)
        self.adapter.activate_parser_extension(log_type, xid)
        after = self._get(log_type, xid)
        archived = []
        for other in live_before:
            try:
                if self._get(log_type, other).get("state") == "ARCHIVED":
                    archived.append(other)
            except Exception:  # noqa: BLE001 - best-effort annotation; the activation already happened
                warnings.append(f"Could not read previous LIVE extension {other} after activation.")
        return self._result("activate", log_type, xid, after, validation_verdict=info["verdict"],
                            validation_errors=info["errors"], live_extension_ids=live_before,
                            archived_extension_ids=archived, warnings=warnings)

    def delete(self, log_type: str, extension_id: str) -> ParserExtensionWriteResult:
        log_type = _require_log_type(log_type)
        xid = normalize_extension_id(extension_id)
        current = self._get(log_type, xid)
        self.adapter.delete_parser_extension(log_type, xid)
        result = self._result("delete", log_type, xid, current)
        if current.get("state") == "LIVE":
            result.warnings.append(f"Deleted the LIVE extension: {log_type} now has no live extension.")
        result.state = None
        return result
