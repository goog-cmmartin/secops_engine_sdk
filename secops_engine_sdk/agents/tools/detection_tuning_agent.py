"""Tools for the Detection Tuning Agent agent.

Subclassed by the generated agent (agents/generated/detection_tuning_agent.py), which registers
these methods as tools. Edit tool behaviour here; the generator only writes wiring.
"""

from typing import Any, Dict, List, Optional
import difflib
from datetime import datetime, timezone
from secops_engine_sdk.agents.core.proposal_manager import PreflightProof
from secops_engine_sdk.agents.core.base_adk_agent import BaseSecOpsAdkAgent


class DetectionTuningAgentTools(BaseSecOpsAdkAgent):
    """Agent-specific tools for Detection Tuning Agent."""

    def find_noisy_rules(
        self,
        lookback_days: int = 14,
        limit: int = 20,
    ) -> Dict[str, Any]:
        """Finds and ranks top firing detection rules across customer and Google-curated rulesets.

        Args:
            lookback_days: Telemetry lookback window (default 14 days).
            limit: Maximum noisy rules to return (default 20).
        """
        if not self.engine:
            return {"status": "ERROR", "message": "SecOpsEngine not configured"}

        batch = self.engine.find_top_noisy_rules(
            lookback_days=lookback_days,
            limit=limit,
        )

        rules_list = []
        for r in batch.rules:
            rules_list.append({
                "rule_id": r.rule_id,
                "rule_name": r.rule_name,
                "rule_type": r.rule_type,
                "alert_state": r.alert_state,
                "detection_count": r.detection_count,
                "ratio_of_total": round(r.detection_count / max(1, batch.total_detections), 4),
            })

        self.executed_tool_calls.append({
            "agent": self.handle,
            "tool": "find_noisy_rules",
            "capability_id": "curated_detections.tuning.top_noisy_rules",
            "arguments": {"lookback_days": lookback_days, "limit": limit},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

        return {
            "status": "SUCCESS",
            "total_rules": len(rules_list),
            "total_detections": batch.total_detections,
            "lookback_window": batch.time_window,
            "rules": rules_list,
        }

    def get_field_value_distribution(
        self,
        rule_id: str,
        dimensions: Optional[List[str]] = None,
        lookback_days: int = 14,
        limit: int = 10,
    ) -> Dict[str, Any]:
        """Analyzes cardinality and entity value distribution across users, commands, hosts, and IPs.

        Args:
            rule_id: The Chronicle rule ID (e.g. 'ur_a6942cbc-45e5-4a6b-830d-d698b8a659f6' or 'ru_...').
            dimensions: List of entity dimensions to profile (e.g. ['users', 'commands', 'hostnames', 'ips']).
            lookback_days: Telemetry lookback window (default 14 days).
            limit: Max entities to return per dimension (default 10).
        """
        if not self.engine:
            return {"status": "ERROR", "message": "SecOpsEngine not configured"}

        report = self.engine.analyze_entity_cardinality(
            rule_id=rule_id,
            dimensions=dimensions,
            lookback_days=lookback_days,
            limit_per_dimension=limit,
        )

        dims = []
        for d in report.dimensions:
            dims.append({
                "dimension": d.dimension,
                "udm_field": d.udm_field,
                "records": [{"value": r.value, "count": r.count} for r in d.records],
            })

        self.executed_tool_calls.append({
            "agent": self.handle,
            "tool": "get_field_value_distribution",
            "capability_id": "curated_detections.tuning.entity_cardinality",
            "arguments": {"rule_id": rule_id, "lookback_days": lookback_days},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

        return {
            "status": "SUCCESS",
            "rule_id": report.rule_id,
            "lookback_window": report.time_window,
            "dimensions": dims,
        }

    def get_detection_event_samples(
        self,
        rule_id: str,
        lookback_days: int = 14,
        limit: int = 10,
    ) -> Dict[str, Any]:
        """Pulls correlated multi-attribute detection samples (user + command + host + IP).

        Args:
            rule_id: The Chronicle rule ID.
            lookback_days: Telemetry lookback window (default 14 days).
            limit: Max samples to return (default 10).
        """
        if not self.engine:
            return {"status": "ERROR", "message": "SecOpsEngine not configured"}

        batch = self.engine.sample_detection_events(
            rule_id=rule_id,
            lookback_days=lookback_days,
            limit=limit,
        )

        samples_list = []
        for s in batch.samples:
            samples_list.append({
                "user": s.user,
                "command_line": s.command_line,
                "hostname": s.hostname,
                "ip": s.ip,
                "count": s.count,
                "last_seen": s.last_seen,
            })

        self.executed_tool_calls.append({
            "agent": self.handle,
            "tool": "get_detection_event_samples",
            "capability_id": "curated_detections.tuning.samples",
            "arguments": {"rule_id": rule_id, "lookback_days": lookback_days, "limit": limit},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

        return {
            "status": "SUCCESS",
            "rule_id": batch.rule_id,
            "total_samples": batch.total_samples,
            "samples": samples_list,
        }

    def synthesize_tuning_proposal(
        self,
        rule_id: str,
        lookback_days: int = 14,
        dominance_threshold: float = 0.20,
    ) -> Dict[str, Any]:
        """Synthesizes safe multi-factor exclusions, tests compiler syntax, and calculates noise reduction.

        Args:
            rule_id: The Chronicle rule ID.
            lookback_days: Telemetry lookback window (default 14 days).
            dominance_threshold: Minimum fraction of detections the top pattern must represent (default 0.20).
        """
        if not self.engine:
            return {"status": "ERROR", "message": "SecOpsEngine not configured"}

        proposal = self.engine.synthesize_detection_tuning(
            rule_id=rule_id,
            lookback_days=lookback_days,
            dominance_threshold=dominance_threshold,
        )

        tuning_widget = {
            "type": "noise_tuning_card",
            "proposal_id": proposal.proposal_id,
            "rule_id": proposal.rule_id,
            "rule_name": proposal.rule_name,
            "rule_type": proposal.rule_type,
            "status": proposal.status,
            "unsuppressed_trigger_count": proposal.unsuppressed_trigger_count,
            "projected_suppressed_count": proposal.projected_suppressed_count,
            "noise_reduction_pct": proposal.noise_reduction_pct,
            "preserved_real_alerts": proposal.preserved_real_alerts,
            "compiler_verified": proposal.compiler_verified,
            "compiler_errors": proposal.compiler_errors,
            "multi_factor_factors": proposal.multi_factor_exclusion.factors if proposal.multi_factor_exclusion else {},
            "multi_factor_guardrails_passed": proposal.multi_factor_exclusion.safety_guardrail_passed if proposal.multi_factor_exclusion else False,
            "guardrail_notes": proposal.multi_factor_exclusion.guardrail_notes if proposal.multi_factor_exclusion else [],
            "entity_distribution": proposal.entity_distribution,
            "unified_diff": proposal.unified_diff,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        self.last_widget = tuning_widget

        self.executed_tool_calls.append({
            "agent": self.handle,
            "tool": "synthesize_tuning_proposal",
            "capability_id": "curated_detections.tuning.synthesize",
            "arguments": {"rule_id": rule_id, "status": proposal.status},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

        return {
            "status": "SUCCESS",
            "proposal": {
                "proposal_id": proposal.proposal_id,
                "rule_id": proposal.rule_id,
                "rule_name": proposal.rule_name,
                "rule_type": proposal.rule_type,
                "tuning_status": proposal.status,
                "unsuppressed_trigger_count": proposal.unsuppressed_trigger_count,
                "projected_suppressed_count": proposal.projected_suppressed_count,
                "noise_reduction_pct": proposal.noise_reduction_pct,
                "preserved_real_alerts": proposal.preserved_real_alerts,
                "compiler_verified": proposal.compiler_verified,
                "compiler_errors": proposal.compiler_errors,
                "multi_factor_exclusion": {
                    "factors": proposal.multi_factor_exclusion.factors if proposal.multi_factor_exclusion else {},
                    "safety_guardrail_passed": proposal.multi_factor_exclusion.safety_guardrail_passed if proposal.multi_factor_exclusion else False,
                    "guardrail_notes": proposal.multi_factor_exclusion.guardrail_notes if proposal.multi_factor_exclusion else [],
                    "yara_l_condition": proposal.multi_factor_exclusion.yara_l_condition if proposal.multi_factor_exclusion else "",
                    "udm_refinement_query": proposal.multi_factor_exclusion.udm_refinement_query if proposal.multi_factor_exclusion else "",
                },
                "entity_distribution": proposal.entity_distribution,
                "unified_diff": proposal.unified_diff,
                "tuned_rule_text": proposal.tuned_rule_text,
            },
            "widget": tuning_widget,
        }

    def submit_tuning_proposal(
        self,
        title: str,
        rule_id: str,
        rationale: str,
        proposed_diff: str,
        tuned_rule_text: str,
        unsuppressed_trigger_count: int,
        projected_suppressed_count: int,
        noise_reduction_pct: float,
        preserved_real_alerts: int,
    ) -> Dict[str, Any]:
        """Submits a formal Human-In-The-Loop tuning proposal to Gas Town .proposals/ and links it to Evidence Fabric.

        Args:
            title: Title describing the tuning proposal.
            rule_id: The Chronicle rule ID being tuned.
            rationale: SME strategic justification detailing why the exclusion is safe and multi-factor.
            proposed_diff: Unified diff showing the exclusion addition.
            tuned_rule_text: Full tuned YARA-L rule text (or UDM refinement query).
            unsuppressed_trigger_count: Baseline detections.
            projected_suppressed_count: Detections suppressed.
            noise_reduction_pct: Percent noise eliminated.
            preserved_real_alerts: Preserved detections.
        """
        is_curated = "ur_" in rule_id or rule_id.startswith("ur_")
        action_type = "CREATE_FINDINGS_REFINEMENT" if is_curated else "UPDATE_RULE_TEXT"
        refinement_query = "\n".join(
            ln for ln in tuned_rule_text.splitlines() if ln.strip() and not ln.strip().startswith("//")
        ).strip() if is_curated else ""

        preflight = PreflightProof(syntax_verified=False, compiler_diagnostics=[])
        if self.engine:
            if not is_curated:
                try:
                    val_res = self.engine.verify_rule(rule_text=tuned_rule_text)
                    preflight.syntax_verified = bool(val_res.success)
                    if val_res.diagnostics:
                        preflight.compiler_diagnostics = [
                            d.get("message") if isinstance(d, dict) else str(d)
                            for d in val_res.diagnostics
                        ]
                    else:
                        preflight.compiler_diagnostics = ["Verified successfully by Chronicle YARA-L 2.0 compiler."]
                except Exception as v_err:
                    preflight.compiler_diagnostics = [f"Compiler preflight check failed: {v_err}"]
            else:
                # Refinement queries are UDM search syntax, not YARA-L: dry-run them with
                # :testFindingsRefinement. 400 = invalid query; 429/other = unverified.
                try:
                    test_res = self.engine.test_findings_refinement(
                        curated_rule_ids=[rule_id], query=refinement_query,
                    )
                    preflight.syntax_verified = True
                    preflight.details["preflight_status"] = "VERIFIED"
                    preflight.details["refinement_test"] = {
                        "total_detections": test_res.total_detections,
                        "excluded_detections": test_res.excluded_detections,
                        "suppression_ratio": test_res.suppression_ratio,
                    }
                    preflight.compiler_diagnostics = [
                        f"Refinement query accepted by Chronicle testFindingsRefinement: "
                        f"would exclude {test_res.excluded_detections} of {test_res.total_detections} "
                        f"detections ({test_res.suppression_ratio:.1%}) over the test window."
                    ]
                except Exception as t_err:
                    status = getattr(t_err, "status", None)
                    msg = getattr(t_err, "api_message", None) or str(t_err)
                    if status == 400:
                        preflight.details["preflight_status"] = "INVALID"
                        preflight.compiler_diagnostics = [f"Refinement query rejected by Chronicle: {msg}"]
                    else:
                        preflight.details["preflight_status"] = "UNVERIFIED"
                        reason = "quota exhausted (429)" if status == 429 else msg
                        preflight.compiler_diagnostics = [
                            f"Refinement query could not be verified ({reason}); re-run preflight before approving."
                        ]

        # Deterministically derive reviewed diff from the exact payload that merge applies (H5)
        if is_curated:
            q_lines = [ln for ln in refinement_query.splitlines() if ln.strip()]
            if not q_lines:
                raise ValueError(f"Cannot submit refinement proposal for '{rule_id}': refinement_query is empty.")
            effective_diff = (
                f"--- a/refinements/{rule_id}.udm\n"
                f"+++ b/refinements/{rule_id}.udm\n"
                f"@@ -0,0 +1,{len(q_lines)} @@\n"
                + "\n".join(f"+{ln}" for ln in q_lines)
                + "\n"
            )
        elif self.engine:
            r_detail = self.engine.get_rule(rule_id, view="FULL")
            orig_text = getattr(r_detail, "rule_text", "") or getattr(r_detail, "text", "")
            if not orig_text or not str(orig_text).strip():
                raise ValueError(
                    f"Cannot submit tuning proposal for '{rule_id}': baseline rule text is empty or unavailable."
                )
            diff_lines = list(difflib.unified_diff(
                orig_text.splitlines(keepends=True),
                tuned_rule_text.splitlines(keepends=True),
                fromfile=f"a/{rule_id}.yaral",
                tofile=f"b/{rule_id}.yaral",
            ))
            effective_diff = "".join(diff_lines)
            if not effective_diff.strip():
                raise ValueError(
                    f"Cannot submit tuning proposal for '{rule_id}': tuned rule text is identical to current live rule."
                )
        else:
            effective_diff = proposed_diff

        mutation_payload = {
            "rule_id": rule_id,
            "action_type": action_type,
            "tuned_rule_text": tuned_rule_text,
            "refinement_query": refinement_query,
            "rule_text": tuned_rule_text if not is_curated else "",
            "unsuppressed_trigger_count": unsuppressed_trigger_count,
            "projected_suppressed_count": projected_suppressed_count,
            "noise_reduction_pct": noise_reduction_pct,
            "preserved_real_alerts": preserved_real_alerts,
        }

        proposal = self.submit_proposal(
            title=title,
            target_resource_id=rule_id,
            action_type=action_type,
            rationale=rationale,
            proposed_diff=effective_diff,
            mutation_payload=mutation_payload,
            preflight=preflight,
        )

        if self.evidence_store:
            self.evidence_store.save_rule_state(rule_id, {
                "last_tuning_proposal_id": proposal.id,
                "noise_reduction_pct": noise_reduction_pct,
                "tuning_status": "TUNING_PROPOSED",
                "last_tuned_at": datetime.now(timezone.utc).isoformat(),
            })

        return {
            "status": "SUCCESS",
            "proposal_id": proposal.id,
            "target_resource_id": rule_id,
            "action_type": action_type,
            "noise_reduction_pct": noise_reduction_pct,
            "syntax_verified": preflight.syntax_verified,
        }
