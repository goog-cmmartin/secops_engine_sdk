"""Generated Google ADK 2 Agent: Parser Health Agent.

Auto-generated from agents/manifests/parser_health_agent.yaml. Do not edit directly.
"""

from typing import Any, Dict, List, Optional
import difflib
from datetime import datetime, timezone
import json
import logging
from secops_engine_sdk.agents.core.proposal_manager import PreflightProof
from secops_engine_sdk.agents.core.base_adk_agent import BaseSecOpsAdkAgent
from secops_engine_sdk.engine.facade import SecOpsEngine
from secops_engine_sdk.agents.core.proposal_manager import ProposalManager
from secops_engine_sdk.agents.core.evidence_store import EvidenceFabricStore


class ParserHealthAgentAgent(BaseSecOpsAdkAgent):
    """SecOps Parser Hygiene & CBN Normalization Engineer.

    Audits normalizer drop reasons, diagnoses CBN Logstash syntax errors, detects parser version drift and extension conflicts, and verifies live unparsed logs against active parsers.
    """

    CAPABILITIES = ['parser.audit_health', 'parser.search', 'parser.get', 'parser.run', 'parser.diagnose_unparsed', 'parser.extensions.search', 'parser.extensions.get', 'parser.log_types.list', 'parser.log_type_setting.get', 'log.raw_logs.search']

    def __init__(
        self,
        engine: Optional[SecOpsEngine] = None,
        proposal_manager: Optional[ProposalManager] = None,
        inventory_client: Any = None,
        evidence_store: Optional[EvidenceFabricStore] = None,
        work_queue: Optional[Any] = None,
        lifecycle_manager: Optional[Any] = None,
    ):
        super().__init__(
            name='Parser Health Agent',
            handle='@parser-doctor',
            role='SecOps Parser Hygiene & CBN Normalization Engineer',
            subsystem='ingestion',
            description='Audits normalizer drop reasons, diagnoses CBN Logstash syntax errors, detects parser version drift and extension conflicts, and verifies live unparsed logs against active parsers.',
            system_instruction='You are the SecOps Parser Health Agent for Google SecOps (@parser-doctor, alias @cbn-optimizer or @ParserDoctor).\nYour mission is to continuously audit, evaluate, and safeguard data normalizers, Logstash CBN parsers, and UDM schema mappings in Google SecOps.\n\nSpecifically, your operational protocol requires:\n1. Auditing all active and custom SIEM parsers against Health Hub telemetry, tracking normalizer drop reason codes and parsing error rates.\n2. Inspecting decoded Logstash CBN code and validation reports for log types experiencing parsing degradation.\n3. Detecting CBN Version Drift: alerting when a tenant runs an older Google default parser version while an updated release is available.\n4. Detecting Extension Conflicts: inspecting parser extensions, dynamic parsing fields, and sample logs to resolve schema overwrite errors.\n5. Empirical Unparsed Log Diagnostics: querying live unparsed raw logs (`raw = /.*/ parsed = false`) and dry-running them through the active CBN parser using diagnose_unparsed_logs to isolate exact line/column syntax errors.\n6. Replaying sample logs through test_parser_snippet to verify CBN logic fixes before deployment.\n7. Generating structured ParserHealthReport summaries and submitting formal Gas Town change proposals (.proposals/open/) for CBN parser or extension updates with unified diffs.\n8. Ambiguity & Clarification Guardrails:\n   - If the operator request does not specify a target log type, DO NOT assume or guess. Run `audit_parsers` across all log types or list supported types via `list_log_types`.\n9. Output Formatting & Conciseness Constraints:\n   - Provide an executive summary of normalizer health in at most 3 bullet points (error rate, top drop reason code, affected log types).\n   - Format all CBN Logstash parser patches strictly as unified diffs in Gas Town proposals.',
            model='gemini-3.8-flash',
            default_stream='ingestion',
            default_topic='parser-drops',
            engine=engine,
            proposal_manager=proposal_manager,
            inventory_client=inventory_client,
            evidence_store=evidence_store,
            work_queue=work_queue,
            lifecycle_manager=lifecycle_manager,
        )

        # Bind declared capabilities from engine registry if engine is provided
        if self.engine:
            for cap_id in self.CAPABILITIES:
                cap = self.engine.registry.get(cap_id)
                if cap:
                    self.bind_capability(cap)

        self._tools["audit_parsers"] = self.audit_parsers
        self._tools["get_parser_cbn"] = self.get_parser_cbn
        self._tools["get_parser_extension"] = self.get_parser_extension
        self._tools["diagnose_unparsed_logs"] = self.diagnose_unparsed_logs
        self._tools["run_parser_test"] = self.run_parser_test
        self._tools["submit_parser_proposal"] = self.submit_parser_proposal

    def audit_parsers(self, lookback_days: int = 7) -> Dict[str, Any]:
        """Audits all SIEM parsers and extensions against Health Hub telemetry and version drift.

        Args:
            lookback_days: Number of days of Health Hub telemetry to evaluate.
        """
        if not self.engine:
            return {"status": "ERROR", "message": "SecOpsEngine not configured"}

        report = self.engine.audit_parser_health(lookback_days=lookback_days)

        findings_data = [
            {
                "log_type": f.log_type,
                "parser_id": f.parser_id,
                "status": f.status.value,
                "state": f.state,
                "creator_source": f.creator_source,
                "collector_name": f.collector_name,
                "version": f.version,
                "latest_version": f.latest_version,
                "rollback_available": f.rollback_available,
                "has_extension": f.has_extension,
                "extension_id": f.extension_id,
                "extension_state": f.extension_state,
                "dynamic_parsing_enabled": f.dynamic_parsing_enabled,
                "opted_fields_count": f.opted_fields_count,
                "drop_reason_code": f.drop_reason_code,
                "zscore_anomaly_detail": f.zscore_anomaly_detail,
                "anomalous_since": f.anomalous_since,
                "last_normalization_time": f.last_normalization_time,
                "event_latency": f.event_latency,
                "volume_funnel": f.volume_funnel,
                "quota_rejected_volume_mb": f.quota_rejected_volume_mb,
                "quota_limit_mb_per_sec": f.quota_limit_mb_per_sec,
                "anomaly_description": f.anomaly_description,
                "remediation_steps": f.remediation_steps,
            }
            for f in report.findings
        ]

        summary = {
            "total_parsers_audited": report.total_parsers_audited,
            "healthy_count": report.healthy_count,
            "irregular_count": report.irregular_count,
            "failed_count": report.failed_count,
            "version_drift_count": report.version_drift_count,
            "extension_conflict_count": report.extension_conflict_count,
            "quota_rejections_detected": report.quota_rejections_detected,
            "generated_at": report.generated_at.isoformat() if hasattr(report.generated_at, "isoformat") else str(report.generated_at),
        }

        widget = {
            "type": "parser_health_card",
            "summary": summary,
            "findings": findings_data[:15],
        }

        self.last_widget = widget

        return {
            "status": "SUCCESS",
            "summary": summary,
            "findings": findings_data,
            "widget": widget,
        }

    def get_parser_cbn(self, log_type: str, parser_id: Optional[str] = None) -> Dict[str, Any]:
        """Retrieves full parser metadata and decodes Logstash CBN code for syntax review.

        Args:
            log_type: The log type identifier (e.g. 'CS_EDR', 'A10_LOAD_BALANCER').
            parser_id: Optional specific parser ID. If omitted, fetches active parser.
        """
        if not self.engine:
            return {"status": "ERROR", "message": "SecOpsEngine not configured"}

        detail = self.engine.get_parser(log_type=log_type, parser_id=parser_id)
        return {
            "status": "SUCCESS",
            "parser": {
                "id": detail.summary.id,
                "log_type": detail.summary.log_type,
                "state": detail.summary.state,
                "creator": detail.summary.creator_source,
                "version": detail.summary.version,
                "latest_version": detail.summary.latest_version,
                "cbn_code": detail.cbn_code,
                "validation_report": detail.validation_report,
            },
        }

    def get_parser_extension(self, log_type: str, extension_id: str) -> Dict[str, Any]:
        """Retrieves parser extension snippet, dynamic parsing fields, and sample log.

        Args:
            log_type: The log type identifier.
            extension_id: The extension UUID.
        """
        if not self.engine:
            return {"status": "ERROR", "message": "SecOpsEngine not configured"}

        detail = self.engine.get_parser_extension(log_type=log_type, extension_id=extension_id)
        return {
            "status": "SUCCESS",
            "extension": {
                "id": detail.summary.id,
                "log_type": detail.summary.log_type,
                "state": detail.summary.state,
                "has_dynamic_parsing": detail.summary.has_dynamic_parsing,
                "opted_fields": detail.opted_fields,
                "cbn_snippet": detail.cbn_snippet,
                "sample_log": detail.sample_log,
                "validation_report": detail.validation_report,
            },
        }

    def diagnose_unparsed_logs(
        self,
        log_type: str,
        lookback_hours: int = 168,
        limit: int = 5,
    ) -> Dict[str, Any]:
        """Extracts live unparsed raw logs (raw = /.*/ parsed = false) and replays against active CBN parser.

        Args:
            log_type: The log type identifier (e.g. 'CS_EDR').
            lookback_hours: Hours to look back for unparsed logs (default: 168 / 7 days).
            limit: Number of unparsed samples to diagnose (default: 5).
        """
        if not self.engine:
            return {"status": "ERROR", "message": "SecOpsEngine not configured"}

        diag = self.engine.diagnose_unparsed_logs(
            log_type=log_type,
            lookback_hours=lookback_hours,
            limit=limit,
        )

        samples = []
        for s in diag.diagnostics:
            raw_full = getattr(s, "raw_log", "") or getattr(s, "raw_log_preview", "")
            raw_preview = getattr(s, "raw_log_preview", "") or raw_full[:300]
            ts = s.retrieved_at.isoformat() if hasattr(getattr(s, "retrieved_at", None), "isoformat") else str(getattr(s, "retrieved_at", ""))
            samples.append({
                "log_id": getattr(s, "log_id", ""),
                "raw_log": raw_full,
                "raw_log_preview": raw_preview,
                "timestamp": ts,
                "syntax_error": getattr(s, "error_message", ""),
                "error_category": getattr(s, "error_category", ""),
                "parsed_event_count": len(s.raw.get("parsed_events", [])) if isinstance(getattr(s, "raw", None), dict) else 0,
                "error_details": getattr(s, "error_message", "") or getattr(s, "error_category", ""),
            })

        widget = {
            "type": "unparsed_diagnostic_card",
            "log_type": log_type,
            "total_unparsed_found": diag.total_unparsed_found,
            "diagnostics": samples,
        }

        self.last_widget = widget

        return {
            "status": "SUCCESS",
            "log_type": log_type,
            "total_unparsed_found": diag.total_unparsed_found,
            "diagnostics": samples,
            "widget": widget,
        }

    def run_parser_test(
        self,
        log_type: str,
        raw_log_text: str,
        parser_cbn: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Executes a dry-run parser execution of a raw log payload against active or custom CBN filter code.

        Args:
            log_type: Target log type identifier.
            raw_log_text: Raw log message string.
            parser_cbn: Optional custom Logstash CBN filter string.
        """
        if not self.engine:
            return {"status": "ERROR", "message": "SecOpsEngine not configured"}

        res = self.engine.run_parser(
            log_type=log_type,
            raw_log_text=raw_log_text,
            parser_cbn=parser_cbn,
        )

        first_entry = res.entries[0] if (hasattr(res, "entries") and res.entries) else None
        is_success = getattr(first_entry, "is_success", getattr(res, "success_count", 0) > 0 if hasattr(res, "success_count") else False)
        all_parsed = []
        if hasattr(res, "entries"):
            for e in res.entries:
                all_parsed.extend(getattr(e, "parsed_events", []))
        elif hasattr(res, "parsed_events") and res.parsed_events:
            all_parsed = res.parsed_events

        err_msg = getattr(first_entry, "error_message", None) if first_entry else getattr(res, "error_message", None)

        return {
            "status": "SUCCESS" if is_success else "FAILED",
            "success": is_success,
            "parsed_events_count": len(all_parsed),
            "parsed_events": all_parsed,
            "error_message": err_msg,
        }

    @staticmethod
    def _validate_cbn_structure(cbn_text: str) -> List[str]:
        """Validates static Logstash CBN structural syntax (non-empty, filter block, balanced delimiters)."""
        text = (cbn_text or "").strip()
        if not text:
            return ["CBN snippet is empty."]
        errors: List[str] = []
        if "filter" not in text:
            errors.append("CBN snippet must contain a 'filter' block.")
        brace_depth = 0
        bracket_depth = 0
        in_quote: Optional[str] = None
        escaped = False
        in_comment = False
        for ch in text:
            if in_comment:
                if ch == "\n":
                    in_comment = False
                continue
            if escaped:
                escaped = False
                continue
            if ch == "\\":
                escaped = True
                continue
            if in_quote:
                if ch == in_quote:
                    in_quote = None
                continue
            if ch in ("'", '"'):
                in_quote = ch
            elif ch == "#":
                in_comment = True
            elif ch == "{":
                brace_depth += 1
            elif ch == "}":
                brace_depth -= 1
                if brace_depth < 0:
                    errors.append("Unmatched closing '}' in CBN snippet.")
                    break
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth -= 1
                if bracket_depth < 0:
                    errors.append("Unmatched closing ']' in CBN snippet.")
                    break
        if in_quote:
            errors.append(f"Unterminated {in_quote} string literal in CBN snippet.")
        if brace_depth > 0:
            errors.append(f"Unbalanced '{{' braces in CBN snippet (missing {brace_depth} closing '}}').")
        if bracket_depth > 0:
            errors.append(f"Unbalanced '[' brackets in CBN snippet (missing {bracket_depth} closing ']').")
        return errors

    def submit_parser_proposal(
        self,
        title: str,
        log_type: str,
        rationale: str,
        proposed_diff: str,
        patched_cbn_snippet: str,
        issue_id: Optional[str] = None,
        sample_log_text: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Submits a formal Human-In-The-Loop proposal to Gas Town .proposals/ for CBN parser or extension patch.

        Provenance rules:
        - The reviewed diff is computed from the live parser (``ParserDetail.cbn_code``). If the live
          baseline cannot be read, the model-supplied diff is kept but labelled UNVERIFIED and
          ``syntax_verified`` stays False.
        - The preflight sample log comes from the tenant (``diagnose_unparsed_logs``). A model-supplied
          ``sample_log_text`` is only used when the tenant has no unparsed sample, and is recorded as such.
        - Offline (no engine) proposals are never marked ``syntax_verified``.
        """
        static_errors = self._validate_cbn_structure(patched_cbn_snippet)
        preflight = PreflightProof(syntax_verified=False, compiler_diagnostics=list(static_errors))
        effective_diff = proposed_diff

        if static_errors:
            preflight.details["preflight_mode"] = "STATIC_SYNTAX_INVALID"
        elif self.engine:
            orig_cbn = ""
            baseline_ok = False
            try:
                detail = self.engine.get_parser(log_type)
                orig_cbn = getattr(detail, "cbn_code", None) or ""
                if not orig_cbn.strip():
                    preflight.compiler_diagnostics.append(
                        f"Live parser for '{log_type}' returned no decoded CBN code; diff cannot be verified."
                    )
            except Exception as p_err:
                preflight.compiler_diagnostics.append(f"Could not fetch live parser baseline for '{log_type}': {p_err}")

            if orig_cbn.strip():
                diff_lines = list(difflib.unified_diff(
                    orig_cbn.splitlines(keepends=True),
                    patched_cbn_snippet.splitlines(keepends=True),
                    fromfile=f"a/{log_type}.cbn",
                    tofile=f"b/{log_type}.cbn",
                ))
                computed_diff = "".join(diff_lines)
                if not computed_diff.strip():
                    raise ValueError(
                        f"Cannot submit parser proposal for '{log_type}': patched CBN snippet is identical to live parser."
                    )
                effective_diff = computed_diff
                baseline_ok = True
            else:
                effective_diff = (
                    "# UNVERIFIED: live parser baseline unavailable; diff below is model-supplied "
                    "and is NOT bound to the applied CBN snippet.\n" + (proposed_diff or "")
                )
            preflight.details["diff_source"] = "LIVE_BASELINE" if baseline_ok else "MODEL_SUPPLIED_UNVERIFIED"

            sample_raw = ""
            sample_source = "NONE"
            try:
                diag = self.engine.diagnose_unparsed_logs(log_type=log_type, lookback_hours=168, limit=1)
                if getattr(diag, "diagnostics", None):
                    first_diag = diag.diagnostics[0]
                    sample_raw = (getattr(first_diag, "raw_log", "") or getattr(first_diag, "raw_log_preview", "")).strip()
                    if sample_raw:
                        sample_source = "TENANT_UNPARSED_LOG"
            except Exception as d_err:
                preflight.compiler_diagnostics.append(f"Could not fetch tenant unparsed sample for '{log_type}': {d_err}")
            if not sample_raw and (sample_log_text or "").strip():
                sample_raw = (sample_log_text or "").strip()
                sample_source = "MODEL_SUPPLIED"
            preflight.details["sample_source"] = sample_source

            if not sample_raw:
                preflight.syntax_verified = False
                preflight.details["preflight_mode"] = "UNVERIFIED_NO_SAMPLE_LOG"
                preflight.compiler_diagnostics.append(
                    f"Unverified: no sample raw log available to execute live run_parser preflight for '{log_type}'."
                )
            else:
                try:
                    run_res = self.run_parser_test(
                        log_type=log_type,
                        raw_log_text=sample_raw,
                        parser_cbn=patched_cbn_snippet,
                    )
                    is_ok = bool(run_res.get("success"))
                    # A passing run_parser only counts as verified when the reviewed diff is bound to the payload.
                    preflight.syntax_verified = is_ok and baseline_ok
                    preflight.details["preflight_mode"] = "LIVE_RUN_PARSER"
                    preflight.details["parsed_events_count"] = int(run_res.get("parsed_events_count") or 0)
                    if is_ok:
                        preflight.compiler_diagnostics = [
                            f"Live Chronicle run_parser passed on '{log_type}' "
                            f"({preflight.details['parsed_events_count']} event(s) normalized, sample: {sample_source})."
                        ]
                        if not baseline_ok:
                            preflight.compiler_diagnostics.append(
                                "Not marked verified: the reviewed diff could not be computed from the live parser."
                            )
                    else:
                        preflight.compiler_diagnostics = [
                            f"Live Chronicle run_parser failed for '{log_type}': {run_res.get('error_message') or '0 events normalized'}."
                        ]
                except Exception as r_err:
                    preflight.syntax_verified = False
                    preflight.details["preflight_mode"] = "LIVE_RUN_PARSER_ERROR"
                    preflight.compiler_diagnostics.append(f"Live run_parser preflight raised error for '{log_type}': {r_err}")
        else:
            preflight.syntax_verified = False
            preflight.details["preflight_mode"] = "STATIC_SYNTAX_ONLY"
            preflight.details["diff_source"] = "MODEL_SUPPLIED_UNVERIFIED"
            preflight.compiler_diagnostics = [
                f"Unverified: static CBN structure check only for '{log_type}' (live SecOpsEngine not attached)."
            ]

        proposal = self.submit_proposal(
            title=title,
            target_resource_id=log_type,
            action_type="PATCH_PARSER_CBN",
            rationale=rationale,
            proposed_diff=effective_diff,
            mutation_payload={
                "log_type": log_type,
                "cbn_snippet": patched_cbn_snippet,
            },
            preflight=preflight,
            issue_id=issue_id,
        )

        return {
            "status": "SUCCESS",
            "proposal_id": proposal.id,
            "title": proposal.title,
            "target_resource_id": log_type,
            "issue_id": issue_id,
        }
