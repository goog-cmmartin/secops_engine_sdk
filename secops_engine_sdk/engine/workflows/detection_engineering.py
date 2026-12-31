"""Detection Engineering stages: Threat Detection Opportunity (TDO) -> synthetic events ->
rule coverage -> rule drafts.

Each stage is a separate call that takes the previous stage's output, so a person can
review and curate what moves forward (the platform's own guidance treats TDOs as untrusted
LLM output). Verified live 2026-12-31 on a demo tenant:
- A two-sentence threat produced 3 TDOs (one per step) in about 20 s; large inputs produce many
  TDOs and long runs, hence the input-size guard.
- Synthetic events for one TDO: 10 events (raw log, UDM, UDM JSON) in about 135 s.
- ``:evaluateRuleCoverage`` (synchronous) is deprecated: 400 "use EvaluateRuleCoverageLongRunning".
  The long-running call ingests the events into the tenant for evaluation (documented
  ``simulationId`` ingestion label), so it is treated as a write.
- Generated rules carry name, description, severity, tactic and technique only in the
  rule's ``meta`` block; the API returns ``ruleText`` (and ``feedbackId``).
"""

import base64
import re
import time
from typing import Any, Callable, Dict, List, Optional, Union

from secops_engine_sdk.engine.domain import (
    CoverageMatch,
    GeneratedRuleDraft,
    RuleCoverageResult,
    RuleGenerateResult,
    SyntheticEvent,
    SyntheticEventsResult,
    TdoGenerateResult,
    ThreatDetectionOpportunity,
)

DEFAULT_MAX_THREAT_CHARS = 4000
_META_LINE = re.compile(r'^\s*([A-Za-z_][\w]*)\s*=\s*"((?:[^"\\]|\\.)*)"\s*$')


def parse_tdo(raw: Dict[str, Any]) -> ThreatDetectionOpportunity:
    mitre = raw.get("mitreInfo") or {}
    return ThreatDetectionOpportunity(
        id=str(raw.get("id") or ""), summary=raw.get("summary") or "", tactics=list(mitre.get("tactics") or []),
        techniques=list(mitre.get("techniques") or []), platform=mitre.get("platform"),
        procedure=mitre.get("procedure"), detection_strategy=mitre.get("detectionStrategy"),
        log_types=[str(x).rsplit("/", 1)[-1] for x in raw.get("logTypes") or []],
        observables=raw.get("observables") or {}, supporting_evidence=list(raw.get("supportingEvidence") or []),
        raw=raw,
    )


def _tdo_raw(tdo: Union[ThreatDetectionOpportunity, Dict[str, Any]]) -> Dict[str, Any]:
    raw = tdo.raw if isinstance(tdo, ThreatDetectionOpportunity) else tdo
    if not isinstance(raw, dict) or not raw.get("id"):
        raise ValueError("tdo must be a ThreatDetectionOpportunity or the unmodified TDO object (with an id).")
    return raw


def rule_meta(rule_text: str) -> Dict[str, str]:
    """Extracts ``key = "value"`` lines from a YARA-L rule's ``meta:`` section."""
    meta: Dict[str, str] = {}
    in_meta = False
    for line in rule_text.splitlines():
        stripped = line.strip()
        if stripped == "meta:":
            in_meta = True
            continue
        if in_meta and stripped.endswith(":") and stripped[:-1].isidentifier():
            break
        if in_meta:
            m = _META_LINE.match(line)
            if m:
                meta[m.group(1)] = m.group(2)
    return meta


class GenerateTdoWorkflow:
    def __init__(self, adapter: Any, ingested_display_names: Optional[Callable[[int], set]] = None,
                 log_type_display_names: Optional[Callable[[], Dict[str, str]]] = None):
        self.adapter = adapter
        self.ingested_display_names = ingested_display_names
        self.log_type_display_names = log_type_display_names

    def execute(self, threat: str, max_chars: int = DEFAULT_MAX_THREAT_CHARS, check_ingestion: bool = True,
                ingestion_lookback_days: int = 7) -> TdoGenerateResult:
        text = str(threat or "").strip()
        if not text:
            raise ValueError("threat text is required.")
        if max_chars and len(text) > max_chars:
            raise ValueError(f"threat is {len(text)} characters (limit {max_chars}). Large inputs produce many TDOs and "
                             "can run for an hour or more; curate the text or raise max_chars deliberately.")
        t0 = time.monotonic()
        res = self.adapter.generate_threat_detection_opportunity(text)
        result = TdoGenerateResult(threat_chars=len(text),
                                   tdos=[parse_tdo(t) for t in res.get("threatDetectionOpportunities") or []],
                                   seconds=round(time.monotonic() - t0, 1))
        if not result.tdos:
            result.warnings.append("No TDOs were generated; try a more specific description of attacker behaviour.")
        if len(result.tdos) > 1:
            result.warnings.append(f"{len(result.tdos)} TDOs generated. Each later stage runs per TDO and takes minutes; "
                                   "pick the ones worth pursuing.")
        for tdo in result.tdos:
            if not tdo.log_types:
                result.warnings.append(f"TDO {tdo.id} has no log types; synthetic events cannot be generated for it.")
        if check_ingestion and result.tdos and self.ingested_display_names and self.log_type_display_names:
            names = self.log_type_display_names()
            ingested = {n.lower() for n in self.ingested_display_names(ingestion_lookback_days * 24)}
            for tdo in result.tdos:
                tdo.log_type_ingestion = {lt: (names.get(lt, lt).lower() in ingested) for lt in tdo.log_types}
                if tdo.log_types and not tdo.ingested_log_types:
                    result.warnings.append(f"TDO {tdo.id}: none of its log types ({', '.join(tdo.log_types)}) had ingestion "
                                           f"in the last {ingestion_lookback_days} days, so rules for it could not fire here.")
        return result


class GenerateSyntheticEventsWorkflow:
    def __init__(self, adapter: Any):
        self.adapter = adapter

    def execute(self, tdo: Union[ThreatDetectionOpportunity, Dict[str, Any]]) -> SyntheticEventsResult:
        raw = _tdo_raw(tdo)
        if not raw.get("logTypes"):
            raise ValueError(f"TDO {raw.get('id')} has no logTypes; the platform cannot generate events for it.")
        t0 = time.monotonic()
        res = self.adapter.generate_synthetic_events(raw)
        events: List[SyntheticEvent] = []
        for item in res.get("syntheticEvents") or []:
            udm = item.get("udm") or {}
            md = udm.get("metadata") or {}
            raw_log = None
            if item.get("rawLog"):
                try:
                    raw_log = base64.b64decode(item["rawLog"]).decode("utf-8", errors="replace")
                except (ValueError, TypeError):
                    raw_log = None
            events.append(SyntheticEvent(udm=udm, udm_json=item.get("udmJson") or "", raw_log=raw_log,
                                         event_type=md.get("eventType"), log_type=md.get("logType"),
                                         event_timestamp=md.get("eventTimestamp")))
        result = SyntheticEventsResult(tdo_id=str(raw["id"]), events=events, seconds=round(time.monotonic() - t0, 1))
        if not events:
            result.warnings.append("No synthetic events were generated.")
        missing_json = sum(1 for ev in events if not ev.udm_json)
        if missing_json:
            result.warnings.append(f"{missing_json} events have no udmJson and cannot be used for coverage evaluation.")
        return result


class EvaluateRuleCoverageWorkflow:
    """Starts a long-running coverage evaluation and (optionally) polls it to completion."""

    def __init__(self, adapter: Any, rule_name_lookup: Optional[Callable[[str], Optional[str]]] = None,
                 sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic):
        self.adapter = adapter
        self.rule_name_lookup = rule_name_lookup
        self._sleep = sleep
        self._clock = clock

    def _finish(self, result: RuleCoverageResult, op: Dict[str, Any]) -> RuleCoverageResult:
        result.raw = op
        result.done = bool(op.get("done"))
        if not result.done:
            return result
        if op.get("error"):
            err = op["error"]
            result.warnings.append(f"Coverage evaluation failed: {err.get('message') or err}")
            return result
        response = op.get("response") or {}
        for item in response.get("coverageResults") or []:
            rule_id = str(item.get("matchedRule") or "")
            name = None
            if rule_id and self.rule_name_lookup:
                try:
                    name = self.rule_name_lookup(rule_id)
                except Exception as ex:  # noqa: BLE001 - name is a convenience; the match stays
                    result.warnings.append(f"Could not look up rule {rule_id}: {ex}")
            result.matches.append(CoverageMatch(rule_id=rule_id, rule_name=name, feedback_id=item.get("feedbackId"),
                                                simulation_id=item.get("simulationId"),
                                                tdo_id=item.get("threatDetectionOpportunityId")))
        result.covered = bool(result.matches)
        return result

    def execute(self, tdo_id: str, events: List[Union[SyntheticEvent, str]], confirm: bool = False,
                exclude_composite: bool = False, wait: bool = True, timeout_s: float = 3600.0,
                poll_s: float = 60.0) -> RuleCoverageResult:
        clean_id = str(tdo_id or "").strip()
        if not clean_id:
            raise ValueError("tdo_id is required (the id of the TDO the events were generated for).")
        udms = [ev.udm_json if isinstance(ev, SyntheticEvent) else str(ev) for ev in events or []]
        udms = [u for u in udms if u and u.strip()]
        if not udms:
            raise ValueError("events must include at least one UDM JSON string.")
        if not confirm:
            raise ValueError("Coverage evaluation ingests the synthetic events into the tenant, where rules evaluate "
                             "them (they can create detections, alerts and cases); pass confirm=True.")
        t0 = self._clock()
        op = self.adapter.evaluate_rule_coverage_long_running(clean_id, udms, exclude_composite=exclude_composite)
        result = RuleCoverageResult(tdo_id=clean_id, event_count=len(udms), operation=op.get("name"))
        if not result.operation and not op.get("done"):
            raise RuntimeError(f"evaluateRuleCoverageLongRunning returned no operation: {op!r}")
        if wait and not op.get("done"):
            while True:
                if self._clock() - t0 >= timeout_s:
                    result.timed_out = True
                    result.warnings.append(f"Still running after {timeout_s}s; check later with "
                                           f"get_rule_coverage({result.operation!r}).")
                    break
                self._sleep(poll_s)
                op = self.adapter.get_long_running_operation(result.operation)
                if op.get("done"):
                    break
        self._finish(result, op)
        result.seconds = round(self._clock() - t0, 1)
        return result

    def check(self, operation: str, tdo_id: str = "", event_count: int = 0) -> RuleCoverageResult:
        op = self.adapter.get_long_running_operation(operation)
        return self._finish(RuleCoverageResult(tdo_id=tdo_id, event_count=event_count, operation=operation), op)


class GenerateRulesWorkflow:
    def __init__(self, adapter: Any, verify: Optional[Callable[[str], Any]] = None):
        self.adapter = adapter
        self.verify = verify

    def execute(self, tdo: Union[ThreatDetectionOpportunity, Dict[str, Any]], verify: bool = True) -> RuleGenerateResult:
        raw = _tdo_raw(tdo)
        t0 = time.monotonic()
        res = self.adapter.generate_rules(raw)
        result = RuleGenerateResult(tdo_id=str(raw["id"]))
        for item in res.get("generatedRules") or []:
            text = item.get("ruleText") or ""
            meta = rule_meta(text)
            m = re.search(r"\brule\s+([A-Za-z_][\w]*)\s*\{", text)
            draft = GeneratedRuleDraft(rule_text=text, rule_name=m.group(1) if m else meta.get("rule_name"), meta=meta,
                                       feedback_id=item.get("feedbackId"))
            if verify and self.verify and text:
                check = self.verify(text)
                draft.compiles = bool(getattr(check, "success", False))
                draft.compile_errors = [getattr(d, "message", str(d)) for d in getattr(check, "diagnostics", []) or []
                                        if str(getattr(d, "severity", "")).upper() == "ERROR"]
                if not draft.compiles:
                    result.warnings.append(f"Rule {draft.rule_name or '(unnamed)'} does not compile: "
                                           f"{'; '.join(draft.compile_errors) or 'see diagnostics'}")
            result.rules.append(draft)
        result.seconds = round(time.monotonic() - t0, 1)
        if not result.rules:
            result.warnings.append("No rules were generated.")
        return result
