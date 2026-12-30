"""Context & Response Agent Integration Readiness & Auto-Gating Workflow.

Verifies which installed SOAR integration instances are genuinely active and working
via live connectivity tests (POST .../integrationInstances/{id}:executeTest), rather
than relying on the static `configured` flag alone.

Classifies every instance as:
  - ACTIVE_HEALTHY     : configured=True and :executeTest returned successful=True
  - CONFIGURED_FAILING : configured=True and :executeTest returned successful=False
  - NO_PING_ACTION     : configured=True, but Ping action is not implemented
  - TEST_ERROR         : :executeTest timed out or raised an API/network error
  - UNCONFIGURED       : configured=False

Computes the per-(integration, environment) `EnvironmentsConfigJson` policy for
`moduleSettings/ContextAgent/properties` so the Context & Response Agent only invokes
verified healthy instances and disables broken/unconfigured integrations.
Runs in dry-run mode by default (apply=False).
"""
from __future__ import annotations

from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
import logging
import time
from typing import Any, Dict, List, Optional, Set

from secops_engine_sdk.adapters.google_secops import GoogleSecOpsAdapter

logger = logging.getLogger(__name__)



_TRANSIENT_HTTP_STATUSES = frozenset({429, 500, 502, 503, 504})


def _is_transient_error(exc: BaseException) -> bool:
    """True for retryable HTTP statuses or a transport-level failure (timeout, reset, ...)."""
    status = getattr(exc, "status", None)
    if isinstance(status, int):
        return status in _TRANSIENT_HTTP_STATUSES
    import http.client

    import requests

    cause = exc.__cause__ or exc
    return isinstance(cause, (requests.RequestException, http.client.HTTPException, ConnectionError, TimeoutError))

class ContextAgentReadinessWorkflow:
    """Audits SOAR integration readiness via :executeTest and optionally syncs ContextAgent settings."""

    def __init__(self, adapter: GoogleSecOpsAdapter):
        self.adapter = adapter

    def _fetch_all_actions(self) -> Dict[str, Dict[str, Any]]:
        by_integ: Dict[str, Dict[str, Any]] = defaultdict(
            lambda: {"total_actions": 0, "ai_categories": set(), "ai_actions": []}
        )
        token: Optional[str] = None
        while True:
            res = self.adapter.list_all_integration_actions(page_size=1000, page_token=token)
            for act in (res.get("actions") or []) if isinstance(res, dict) else []:
                ig = act.get("integration") or ""
                if not ig:
                    continue
                by_integ[ig]["total_actions"] += 1
                cats = act.get("aiCategories") or []
                if cats:
                    for c in cats:
                        by_integ[ig]["ai_categories"].add(str(c))
                    by_integ[ig]["ai_actions"].append(act.get("displayName") or "")
            token = res.get("nextPageToken") if isinstance(res, dict) else None
            if not token:
                break
        return {
            ig: {
                "total_actions": info["total_actions"],
                "ai_categories": sorted(info["ai_categories"]),
                "ai_action_count": len(info["ai_actions"]),
            }
            for ig, info in by_integ.items()
        }

    def _fetch_all_instances(self) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        token: Optional[str] = None
        while True:
            res = self.adapter.list_all_integration_instances(page_size=1000, page_token=token)
            batch = (res.get("integrationInstances") or []) if isinstance(res, dict) else []
            items.extend(batch)
            token = res.get("nextPageToken") if isinstance(res, dict) else None
            if not token or not batch:
                break
        return items

    def _fetch_all_environments(self) -> List[str]:
        envs: List[str] = []
        token: Optional[str] = None
        while True:
            res = self.adapter.list_soar_environments(
                fields="environments.displayName,totalSize,nextPageToken",
                page_size=1000,
                page_token=token,
            )
            batch = (res.get("environments") or []) if isinstance(res, dict) else []
            for e in batch:
                dn = (e.get("displayName") or "").strip()
                if dn and dn not in envs:
                    envs.append(dn)
            token = res.get("nextPageToken") if isinstance(res, dict) else None
            if not token or not batch:
                break
        return sorted(envs)

    def _test_instance(
        self,
        inst: Dict[str, Any],
        actions_map: Dict[str, Dict[str, Any]],
    ) -> Dict[str, Any]:
        integ = inst.get("integrationIdentifier") or ""
        iid = inst.get("identifier") or ""
        name = inst.get("displayName") or ""
        env = inst.get("environment") or ""
        configured = bool(inst.get("configured"))
        sys_def = bool(inst.get("systemDefault"))
        ai_info = actions_map.get(integ, {"total_actions": 0, "ai_categories": [], "ai_action_count": 0})

        row: Dict[str, Any] = {
            "integration": integ,
            "instance_id": iid,
            "display_name": name,
            "environment": env,
            "configured": configured,
            "system_default": sys_def,
            "total_actions": ai_info["total_actions"],
            "ai_categories": ai_info["ai_categories"],
            "ai_action_count": ai_info["ai_action_count"],
            "status": "UNCONFIGURED",
            "message": "",
        }
        if not configured:
            return row

        for attempt in range(4):
            try:
                res = self.adapter.test_integration_instance(integ, iid)
                ok = bool(res.get("successful")) if isinstance(res, dict) else False
                msg = str((res.get("message") if isinstance(res, dict) else "") or "").strip().replace("\n", " ")[:220]
                if ok:
                    row["status"] = "ACTIVE_HEALTHY"
                elif "ping action is not implemented" in msg.lower():
                    row["status"] = "NO_PING_ACTION"
                else:
                    row["status"] = "CONFIGURED_FAILING"
                row["message"] = msg
                return row
            except Exception as exc:
                err_s = str(exc).replace("\n", " ")
                # :executeTest is a POST, so the adapter does not retry it. Retry here on
                # transient HTTP statuses and transport failures only, judged by type and
                # status code rather than by matching text in the message.
                if _is_transient_error(exc) and attempt < 3:
                    time.sleep(2.0 * (2 ** attempt))
                    continue
                row["status"] = "TEST_ERROR"
                row["message"] = err_s[:220]
                return row
        return row

    VALID_POLICIES = ("HEALTHY_ONLY", "INSTALLED_ANY", "PRESERVE", "DISABLED")

    @staticmethod
    def _pick_healthy_instance(
        healthy_instances: List[Dict[str, Any]],
        env: str,
        include_system_default: bool,
    ) -> Optional[Dict[str, Any]]:
        """Prefers exact-env non-default > wildcard non-default > exact-env default > wildcard default."""
        tiers = [
            (env, False),
            ("*", False),
        ]
        if include_system_default:
            tiers.extend([(env, True), ("*", True)])
        for target_env, is_def in tiers:
            for inst in healthy_instances:
                if inst["environment"] == target_env and bool(inst["system_default"]) == is_def:
                    return inst
        return None

    @staticmethod
    def _pick_any_instance(
        all_instances: List[Dict[str, Any]],
        env: str,
        include_system_default: bool,
    ) -> Optional[Dict[str, Any]]:
        """Picks best installed instance for env (or *), preferring healthy > configured > unconfigured."""
        env_tiers = [(env, False), ("*", False)]
        if include_system_default:
            env_tiers.extend([(env, True), ("*", True)])
        for target_env, is_def in env_tiers:
            candidates = [
                inst for inst in all_instances
                if inst["environment"] == target_env and bool(inst["system_default"]) == is_def
            ]
            if not candidates:
                continue
            candidates.sort(
                key=lambda x: (
                    0 if x.get("status") == "ACTIVE_HEALTHY" else 1,
                    0 if x.get("configured") else 1,
                    x.get("display_name", ""),
                )
            )
            return candidates[0]
        return None

    def execute(
        self,
        environments: str = "*",
        apply: bool = False,
        ai_only: bool = True,
        context_policy: Optional[str] = None,
        response_policy: Optional[str] = None,
        enable_remediation_for_healthy: bool = True,
        preserve_existing_remediation: bool = False,
        include_system_default: bool = True,
        workers: int = 4,
    ) -> Dict[str, Any]:
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        ctx_policy = (context_policy or "HEALTHY_ONLY").strip().upper()
        if response_policy is not None and str(response_policy).strip():
            resp_policy = str(response_policy).strip().upper()
        elif preserve_existing_remediation:
            resp_policy = "PRESERVE"
        elif enable_remediation_for_healthy:
            resp_policy = "HEALTHY_ONLY"
        else:
            resp_policy = "DISABLED"

        if ctx_policy not in self.VALID_POLICIES:
            raise ValueError(f"Invalid context_policy {ctx_policy!r}; expected one of {self.VALID_POLICIES}")
        if resp_policy not in self.VALID_POLICIES:
            raise ValueError(f"Invalid response_policy {resp_policy!r}; expected one of {self.VALID_POLICIES}")

        actions_map = self._fetch_all_actions()
        instances = self._fetch_all_instances()
        all_envs = self._fetch_all_environments()

        env_filter = {e.strip() for e in (environments or "*").split(",") if e.strip()} or {"*"}
        target_envs = all_envs if "*" in env_filter else [e for e in all_envs if e in env_filter]

        # Fetch current ContextAgent settings
        current_props_raw = self.adapter.get_context_agent_settings()
        current_props = {
            (p.get("displayName") or str(p.get("name", "")).split("/")[-1]): p.get("value", "")
            for p in (current_props_raw.get("moduleSettingsProperties") or [])
        }
        try:
            current_env_cfg: Dict[str, Dict[str, Any]] = json.loads(
                current_props.get("EnvironmentsConfigJson") or "{}"
            )
        except Exception:
            current_env_cfg = {}

        # Run live :executeTest across all configured instances
        tested: List[Dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            futs = [pool.submit(self._test_instance, inst, actions_map) for inst in instances]
            for fut in as_completed(futs):
                tested.append(fut.result())
        tested.sort(key=lambda r: (r["status"], r["integration"], r["environment"]))

        status_counts = Counter(r["status"] for r in tested)
        all_by_integ: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        healthy_by_integ: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        test_error_by_integ: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for r in tested:
            all_by_integ[r["integration"]].append(r)
            if r["status"] == "ACTIVE_HEALTHY":
                healthy_by_integ[r["integration"]].append(r)
            elif r["status"] == "TEST_ERROR":
                test_error_by_integ[r["integration"]].append(r)

        # Determine which integrations to include in EnvironmentsConfigJson
        managed_integrations: Set[str] = set(current_env_cfg.keys())
        for ig, info in actions_map.items():
            if not ai_only or info["ai_categories"]:
                managed_integrations.add(ig)

        # Build proposed EnvironmentsConfigJson (preserving non-target environments verbatim)
        proposed_env_cfg: Dict[str, Dict[str, Any]] = {
            ig: dict(env_map) for ig, env_map in current_env_cfg.items()
        }

        changes: List[Dict[str, Any]] = []
        enabled_integrations: List[str] = []
        context_enabled_integrations: List[str] = []
        response_enabled_integrations: List[str] = []
        disabled_integrations: List[str] = []
        preserved_on_test_error: List[str] = []

        for ig in sorted(managed_integrations):
            ai_cats = actions_map.get(ig, {}).get("ai_categories", [])
            has_remediation = "Remediation" in ai_cats
            ig_all = all_by_integ.get(ig, [])
            ig_healthy = healthy_by_integ.get(ig, [])
            ig_errors = test_error_by_integ.get(ig, [])
            if ig not in proposed_env_cfg:
                proposed_env_cfg[ig] = {}

            any_ctx_for_ig = False
            any_resp_for_ig = False
            any_preserved_for_ig = False
            for env in target_envs:
                healthy_inst = self._pick_healthy_instance(ig_healthy, env, include_system_default)
                any_inst = self._pick_any_instance(ig_all, env, include_system_default)
                prev_entry = proposed_env_cfg[ig].get(env)

                # 1. Context Agent enablement (executionEnable)
                ctx_inst: Optional[Dict[str, Any]] = None
                if ctx_policy == "HEALTHY_ONLY":
                    if healthy_inst is not None:
                        ctx_enabled = True
                        ctx_inst = healthy_inst
                    elif ig_errors and prev_entry and prev_entry.get("executionEnable"):
                        ctx_enabled = True
                        any_preserved_for_ig = True
                    else:
                        ctx_enabled = False
                elif ctx_policy == "INSTALLED_ANY":
                    ctx_enabled = any_inst is not None
                    ctx_inst = any_inst
                elif ctx_policy == "PRESERVE":
                    ctx_enabled = bool(prev_entry.get("executionEnable")) if prev_entry else False
                else:  # DISABLED
                    ctx_enabled = False

                # 2. Response / Remediation Agent enablement (remediationExecutionEnable)
                resp_inst: Optional[Dict[str, Any]] = None
                if resp_policy == "HEALTHY_ONLY":
                    if has_remediation and healthy_inst is not None:
                        resp_enabled = True
                        resp_inst = healthy_inst
                    elif ig_errors and prev_entry and prev_entry.get("remediationExecutionEnable"):
                        resp_enabled = True
                        any_preserved_for_ig = True
                    else:
                        resp_enabled = False
                elif resp_policy == "INSTALLED_ANY":
                    if has_remediation and any_inst is not None:
                        resp_enabled = True
                        resp_inst = any_inst
                    else:
                        resp_enabled = False
                elif resp_policy == "PRESERVE":
                    resp_enabled = bool(prev_entry.get("remediationExecutionEnable")) if prev_entry else False
                else:  # DISABLED
                    resp_enabled = False

                # 3. Resolve selectedInstance & automaticSelection
                chosen = ctx_inst or resp_inst
                if chosen is not None:
                    selected_id = chosen["instance_id"]
                    auto_sel = False
                elif (ctx_enabled or resp_enabled) and prev_entry:
                    selected_id = prev_entry.get("selectedInstance")
                    auto_sel = bool(prev_entry.get("automaticSelection", False))
                else:
                    selected_id = None
                    auto_sel = False

                if ctx_enabled:
                    any_ctx_for_ig = True
                if resp_enabled:
                    any_resp_for_ig = True

                desired_entry = {
                    "selectedInstance": selected_id,
                    "automaticSelection": auto_sel,
                    "executionEnable": ctx_enabled,
                    "remediationExecutionEnable": resp_enabled,
                }

                if prev_entry != desired_entry:
                    changes.append(
                        {
                            "integration": ig,
                            "environment": env,
                            "previous": prev_entry,
                            "proposed": desired_entry,
                            "selected_instance_name": chosen["display_name"] if chosen else None,
                        }
                    )
                proposed_env_cfg[ig][env] = desired_entry

            if any_preserved_for_ig:
                preserved_on_test_error.append(ig)
            if any_ctx_for_ig:
                context_enabled_integrations.append(ig)
            if any_resp_for_ig:
                response_enabled_integrations.append(ig)
            if any_ctx_for_ig or any_resp_for_ig:
                enabled_integrations.append(ig)
            else:
                disabled_integrations.append(ig)

        applied = False
        apply_response: Optional[Dict[str, Any]] = None
        if apply and changes:
            apply_response = self.adapter.update_context_agent_settings(
                [
                    {
                        "name": "EnvironmentsConfigJson",
                        "value": json.dumps(proposed_env_cfg, separators=(",", ":")),
                    }
                ]
            )
            applied = True

        return {
            "status": "APPLIED" if applied else ("DRY_RUN" if not apply else "NO_CHANGES"),
            "checked_at_utc": now_str,
            "context_agent_enabled": current_props.get("Enabled"),
            "context_policy": ctx_policy,
            "response_policy": resp_policy,
            "target_environments": target_envs,
            "total_instances": len(tested),
            "status_counts": dict(status_counts),
            "managed_integrations_count": len(managed_integrations),
            "enabled_integrations": enabled_integrations,
            "context_enabled_integrations": context_enabled_integrations,
            "response_enabled_integrations": response_enabled_integrations,
            "disabled_integrations": disabled_integrations,
            "preserved_on_test_error": preserved_on_test_error,
            "changes_count": len(changes),
            "changes_sample": changes[:25],
            "instances": tested,
            "applied": applied,
            "apply_response": apply_response,
        }
