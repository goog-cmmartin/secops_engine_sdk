"""Custom AI Response Advisor Workflow (Stage 1: Dynamic Response + Playbook Matching).

Gathers case, alert, entity, and TINA investigation context, discovers environment-scoped
remediation actions and existing SOAR playbooks, and uses Gemini (Vertex AI) to produce:
  1. A grounded, entity-scoped dynamic response plan (restricted to actions installed in
     the case's SOAR environment, keeping prompt size compact to avoid timeouts).
  2. Existing SOAR playbook matching (FULL_MATCH / PARTIAL_MATCH / NO_MATCH) with
     explicit coverage gap analysis.
  3. A draft-playbook recommendation when no existing playbook covers the incident.
"""
from __future__ import annotations

import copy
import json
import os
import re
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SHA1_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_MD5_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_ARN_RE = re.compile(r"^arn:aws[-a-z0-9]*:", re.IGNORECASE)

# Internal/low-signal remediation utilities excluded unless explicitly needed
_LOW_SIGNAL_REMEDIATION_INTEGRATIONS = {
    "SiemplifyUtilities",
    "VertexAI",
    "VirusTotalV3",
}


def _infer_entity_type(identifier: str, raw_type: str) -> str:
    """Infers true entity type when SOAR classifies an entity as GENERICENTITY."""
    rt = (raw_type or "").upper().strip()
    if rt and rt != "GENERICENTITY":
        return rt
    val = (identifier or "").strip()
    if _IPV4_RE.match(val):
        return "ADDRESS"
    if _SHA256_RE.match(val) or _SHA1_RE.match(val) or _MD5_RE.match(val):
        return "FILEHASH"
    if _EMAIL_RE.match(val) or _ARN_RE.match(val):
        return "USER"
    if "." in val and " " not in val and not val.startswith("http"):
        return "HOSTNAME"
    return rt or "GENERICENTITY"


def _tokenize(text: str) -> Set[str]:
    return {
        tok for tok in re.split(r"[^a-z0-9]+", (text or "").lower())
        if len(tok) >= 3 and tok not in {"cymbal", "response", "alert", "case", "the", "and", "for", "with"}
    }


def _strip_json_fences(text: str) -> str:
    s = (text or "").strip()
    if s.startswith("```"):
        s = re.sub(r"^```[a-zA-Z]*\s*", "", s)
        s = re.sub(r"\s*```$", "", s)
    return s.strip()


class ResponseAdvisorWorkflow:
    """Grounded AI Response Advisor: dynamic actions + existing playbook matching."""

    def __init__(self, adapter: Any):
        self.adapter = adapter

    def _fetch_all_instances(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        tok: Optional[str] = None
        for _ in range(25):
            res = self.adapter.list_all_integration_instances(page_size=200, page_token=tok)
            out.extend(res.get("integrationInstances") or [])
            tok = res.get("nextPageToken")
            if not tok:
                break
        return out

    def _fetch_all_actions(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        tok: Optional[str] = None
        for _ in range(30):
            res = self.adapter.list_all_integration_actions(page_size=500, page_token=tok)
            out.extend(res.get("actions") or [])
            tok = res.get("nextPageToken")
            if not tok:
                break
        return out

    @staticmethod
    def _pick_env_instances(
        instances: List[Dict[str, Any]],
        env: str,
        include_unconfigured: bool = True,
    ) -> Dict[str, Dict[str, Any]]:
        """Maps integrationIdentifier -> best instance for env (preferring exact env > *, configured > unconfigured)."""
        by_integ: Dict[str, List[Dict[str, Any]]] = {}
        for inst in instances:
            if not include_unconfigured and not inst.get("configured"):
                continue
            ig = inst.get("integrationIdentifier") or ""
            if not ig:
                parts = str(inst.get("name", "")).split("/")
                if "integrations" in parts:
                    idx = parts.index("integrations")
                    if idx + 1 < len(parts):
                        ig = parts[idx + 1]
            if not ig:
                continue
            inst_env = inst.get("environment") or ""
            if inst_env not in (env, "*"):
                continue
            by_integ.setdefault(ig, []).append(inst)

        chosen: Dict[str, Dict[str, Any]] = {}
        for ig, cands in by_integ.items():
            cands.sort(
                key=lambda x: (
                    0 if x.get("environment") == env else 1,
                    0 if not x.get("systemDefault") else 1,
                    0 if x.get("configured") else 1,
                    x.get("displayName", ""),
                )
            )
            best = cands[0]
            chosen[ig] = {
                "instance_id": best.get("identifier") or str(best.get("name", "")).split("/")[-1],
                "display_name": best.get("displayName") or ig,
                "environment": best.get("environment") or "",
                "configured": bool(best.get("configured")),
            }
        return chosen

    def _discover_remediation_catalog(
        self,
        env: str,
        include_unconfigured: bool = True,
    ) -> Tuple[List[Dict[str, Any]], Dict[Tuple[str, str], Dict[str, Any]]]:
        instances = self._fetch_all_instances()
        env_insts = self._pick_env_instances(instances, env, include_unconfigured=include_unconfigured)
        actions = self._fetch_all_actions()

        catalog: List[Dict[str, Any]] = []
        lookup: Dict[Tuple[str, str], Dict[str, Any]] = {}
        for a in actions:
            ig = a.get("integration") or ""
            if not ig or ig not in env_insts or ig in _LOW_SIGNAL_REMEDIATION_INTEGRATIONS:
                continue
            cats = a.get("aiCategories") or []
            if "Remediation" not in cats:
                continue
            act_name = a.get("displayName") or ""
            if not act_name:
                continue
            inst_info = env_insts[ig]
            entry = {
                "integration": ig,
                "action_name": act_name,
                "description": str(a.get("description") or "").strip()[:160],
                "entity_types": a.get("entityTypes") or [],
                "instance_id": inst_info["instance_id"],
                "instance_name": inst_info["display_name"],
                "instance_environment": inst_info["environment"],
                "configured": inst_info["configured"],
            }
            catalog.append(entry)
            lookup[(ig, act_name)] = entry

        catalog.sort(key=lambda x: (x["integration"], x["action_name"]))
        return catalog, lookup

    def _discover_matching_playbooks(
        self,
        env: str,
        case_title: str,
        rule_generators: List[str],
        max_inspect: int = 5,
    ) -> List[Dict[str, Any]]:
        cards = self.adapter.get_playbook_menu_cards(playbook_types=["REGULAR"]) or []
        query_tokens = _tokenize(case_title + " " + " ".join(rule_generators))
        rule_set = {r.lower().strip() for r in rule_generators if r}

        candidates: List[Tuple[int, Dict[str, Any]]] = []
        for c in cards:
            if c.get("isEnabled") is False:
                continue
            pb_envs = c.get("environments") or []
            if pb_envs and env not in pb_envs and "*" not in pb_envs:
                continue
            pb_tokens = _tokenize(f"{c.get('name', '')} {c.get('description', '')}")
            score = len(query_tokens & pb_tokens)
            candidates.append((score, c))

        candidates.sort(key=lambda x: (-x[0], x[1].get("name", "")))
        top_cards = [c for _, c in candidates[:max_inspect]]

        def _inspect(card: Dict[str, Any]) -> Optional[Dict[str, Any]]:
            ident = card.get("identifier")
            if not ident:
                return None
            try:
                full = self.adapter.get_playbook_full_info(ident)
            except Exception:
                return None
            trig_conds = (full.get("trigger") or {}).get("conditions") or []
            trig_rules = [str(tc.get("value") or "") for tc in trig_conds if tc.get("value")]
            exact_rule_match = any(tr.lower().strip() in rule_set for tr in trig_rules)

            steps_summary = []
            for s in full.get("steps") or []:
                st = s.get("type")
                if st in ("ACTION", "MULTI_CHOICE_QUESTION", "NESTED_WORKFLOW"):
                    act = s.get("actionName") or s.get("name") or ""
                    inst = s.get("instanceName") or ""
                    ig = s.get("integration") or ""
                    if ig in ("Siemplify", "Tools", "Flow") and st == "ACTION":
                        continue
                    steps_summary.append(f"{inst} ({act})" if act and act != inst else inst)

            return {
                "identifier": ident,
                "name": full.get("name") or card.get("name"),
                "description": str(full.get("description") or "").strip()[:220],
                "environments": full.get("environments") or [],
                "exact_rule_match": exact_rule_match,
                "trigger_rules_sample": trig_rules[:6],
                "key_steps": steps_summary[:12],
            }

        results: List[Dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=min(5, max(1, len(top_cards)))) as pool:
            for item in pool.map(_inspect, top_cards):
                if item:
                    results.append(item)
        results.sort(key=lambda x: (0 if x["exact_rule_match"] else 1, x["name"]))
        return results

    def _call_gemini(
        self,
        prompt: str,
        model: str = "gemini-2.5-flash",
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Calls Vertex AI Gemini via REST using the adapter's WIF/SA/ADC bearer token."""
        import requests

        project_id = (
            getattr(self.adapter, "project_id", None)
            or os.environ.get("SECOPS_PROJECT_ID")
            or os.environ.get("GOOGLE_CLOUD_PROJECT")
        )
        if not project_id:
            raise ValueError("GCP project_id is required to invoke Vertex AI Gemini.")

        if hasattr(self.adapter, "_get_auth_token"):
            token = self.adapter._get_auth_token()
        else:
            import google.auth
            from google.auth.transport.requests import Request
            creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
            creds.refresh(Request())
            token = creds.token

        url = (
            f"https://aiplatform.googleapis.com/v1/projects/{project_id}"
            f"/locations/global/publishers/google/models/{model}:generateContent"
        )
        body = {
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": {
                "temperature": 0.1,
                "responseMimeType": "application/json",
            },
        }
        t0 = time.monotonic()
        resp = requests.post(
            url,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            json=body,
            timeout=90,
        )
        latency_ms = int((time.monotonic() - t0) * 1000)
        if not resp.ok:
            raise RuntimeError(f"Vertex AI Gemini HTTP {resp.status_code}: {resp.text[:400]}")
        data = resp.json()
        candidates = data.get("candidates") or []
        parts = ((candidates[0].get("content") or {}).get("parts") or []) if candidates else []
        raw_text = _strip_json_fences("".join(str(p.get("text") or "") for p in parts))
        parsed = json.loads(raw_text)

        usage = data.get("usageMetadata") or {}
        meta = {
            "model": model,
            "latency_ms": latency_ms,
            "prompt_tokens": usage.get("promptTokenCount"),
            "output_tokens": usage.get("candidatesTokenCount"),
            "total_tokens": usage.get("totalTokenCount"),
        }
        return parsed, meta

    @staticmethod
    def _set_step_param(step: Dict[str, Any], name: str, value: Any) -> None:
        for p in step.setdefault("parameters", []):
            if p.get("name") == name:
                if value is None:
                    p.pop("value", None)
                else:
                    p["value"] = value
                return
        entry: Dict[str, Any] = {"name": name, "isMandatory": False}
        if value is not None:
            entry["value"] = value
        step["parameters"].append(entry)

    def _create_draft_playbook(
        self,
        env: str,
        case_title: str,
        rule_generators: List[str],
        suggested_name: str,
        actions: List[Dict[str, Any]],
        category_name: str = "Cymbal",
    ) -> Dict[str, Any]:
        """Creates a disabled (isEnabled=False) draft SOAR playbook cloned from a live tenant template."""
        if not actions:
            return {"status": "SKIPPED", "reason": "No validated containment actions to compile."}

        cards = self.adapter.get_playbook_menu_cards(playbook_types=["REGULAR"]) or []
        tmpl_doc: Optional[Dict[str, Any]] = None
        t_action: Optional[Dict[str, Any]] = None
        t_question: Optional[Dict[str, Any]] = None
        for c in cards:
            ident = c.get("identifier")
            if not ident:
                continue
            try:
                full = self.adapter.get_playbook_full_info(ident)
            except Exception:
                continue
            steps = full.get("steps") or []
            a_step = next((s for s in steps if s.get("type") == "ACTION"), None)
            q_step = next((s for s in steps if s.get("type") == "MULTI_CHOICE_QUESTION"), None)
            if a_step and q_step:
                tmpl_doc, t_action, t_question = full, a_step, q_step
                break

        if not (tmpl_doc and t_action and t_question):
            return {"status": "ERROR", "reason": "Could not find a live playbook with ACTION and MULTI_CHOICE_QUESTION templates."}

        # Resolve categoryId if available
        cat_id = tmpl_doc.get("categoryId", 4)
        resolved_cat_name = tmpl_doc.get("categoryName", category_name)
        try:
            cats = self.adapter.get_playbook_categories() or []
            for cat in cats:
                cname = cat.get("name") or cat.get("categoryName") or ""
                if cname.lower() == category_name.lower():
                    cat_id = cat.get("id") or cat.get("categoryId") or cat_id
                    resolved_cat_name = cname
                    break
        except Exception:
            pass

        clean_name = re.sub(r"[^A-Za-z0-9 ]+", " ", suggested_name or case_title)
        clean_name = re.sub(r"\s+", " ", clean_name).strip()[:68]
        if not clean_name.lower().startswith("ai draft"):
            clean_name = f"AI Draft {clean_name}"

        now_ms = str(int(time.time() * 1000))
        pb_id = str(uuid.uuid4())
        shell = copy.deepcopy(tmpl_doc)
        for k in ("id", "steps", "stepsRelations", "overviewTemplates"):
            shell.pop(k, None)

        trig_rules = [r for r in rule_generators if r][:5] or ["ai_draft_placeholder_rule"]
        shell.update({
            "identifier": pb_id,
            "originalPlaybookIdentifier": pb_id,
            "name": clean_name,
            "description": f"AI-drafted containment playbook for {case_title} ({env}). Created disabled for SOC engineering review.",
            "environments": [env],
            "categoryName": resolved_cat_name,
            "categoryId": cat_id,
            "isEnabled": False,
            "isDebugMode": True,
            "creationTimeUnixTimeInMs": now_ms,
            "modificationTimeUnixTimeInMs": now_ms,
            "debugData": {},
            "version": "0",
            "overviewTemplates": [],
            "trigger": {
                "identifier": str(uuid.uuid4()),
                "type": "RULE_NAME",
                "logicalOperator": "OR",
                "reactionLogicalOperator": "OR",
                "conditions": [{"value": r, "matchType": "EQUAL"} for r in trig_rules],
            },
        })

        steps_out: List[Dict[str, Any]] = []
        rels_out: List[Dict[str, Any]] = []

        # 1. Approval gate question scoped to primary containment target scope
        primary_scope = actions[0].get("target_scope") or "All entities"
        q_step = copy.deepcopy(t_question)
        q_id = str(uuid.uuid4())
        q_step.update({
            "identifier": q_id,
            "originalStepIdentifier": str(uuid.uuid4()),
            "instanceName": "Approve AI containment",
            "workflowIdentifier": pb_id,
            "creationTimeUnixTimeInMs": now_ms,
            "modificationTimeUnixTimeInMs": now_ms,
            "isDebugMockData": False,
            "isTouchedByAi": True,
        })
        q_step.pop("debugData", None)
        action_list_txt = ", ".join(f"{a['integration']} ({a['action_name']})" for a in actions[:4])
        self._set_step_param(q_step, "Question", f"Approve AI-drafted containment ({action_list_txt})?")
        self._set_step_param(q_step, "Answers", json.dumps({"1": "Yes", "2": "No"}))
        self._set_step_param(q_step, "SelectedScopeName", primary_scope)
        steps_out.append(q_step)

        # 2. Containment actions on branch 1 (Yes)
        prev_id = q_id
        used_titles: Set[str] = {"Approve AI containment"}
        for idx, act in enumerate(actions[:6], 1):
            a_step = copy.deepcopy(t_action)
            sid = str(uuid.uuid4())
            osid = str(uuid.uuid4())
            full_act_name = f"{act['integration']}_{act['action_name']}"
            base_title = f"{act['integration']} {act['action_name']}"[:48]
            title = base_title if base_title not in used_titles else f"{base_title[:42]} {idx}"
            used_titles.add(title)
            a_step.update({
                "identifier": sid,
                "originalStepIdentifier": osid,
                "instanceName": title,
                "name": full_act_name,
                "actionName": full_act_name,
                "integration": act["integration"],
                "description": str(act.get("rationale") or "AI-drafted containment step.")[:200],
                "workflowIdentifier": pb_id,
                "isAutomatic": True,
                "autoSkipOnFailure": True,
                "isDebugMockData": True,
                "isTouchedByAi": True,
                "creationTimeUnixTimeInMs": now_ms,
                "modificationTimeUnixTimeInMs": now_ms,
                "debugData": {
                    "originalWorkflowIdentifier": pb_id,
                    "originalStepIdentifier": osid,
                    "resultValue": "True",
                },
            })
            self._set_step_param(a_step, "ScriptName", full_act_name)
            self._set_step_param(a_step, "ScriptParametersEntityFields", json.dumps(act.get("parameters") or {}))
            self._set_step_param(a_step, "SelectedScopeName", act.get("target_scope") or "All entities")
            self._set_step_param(a_step, "FallbackIntegrationInstance", None)
            steps_out.append(a_step)

            rel: Dict[str, Any] = {"fromStep": prev_id, "toStep": sid, "destinationActionStatus": "FAULTED"}
            if prev_id == q_id:
                rel["condition"] = "1"
            rels_out.append(rel)
            prev_id = sid

        # 3. Declined comment on branch 2 (No)
        no_step = copy.deepcopy(t_action)
        no_id = str(uuid.uuid4())
        no_step.update({
            "identifier": no_id,
            "originalStepIdentifier": str(uuid.uuid4()),
            "instanceName": "Record containment declined",
            "name": "Siemplify_Case Comment",
            "actionName": "Siemplify_Case Comment",
            "integration": "Siemplify",
            "workflowIdentifier": pb_id,
            "isAutomatic": True,
            "autoSkipOnFailure": True,
            "isDebugMockData": False,
            "isTouchedByAi": True,
            "creationTimeUnixTimeInMs": now_ms,
            "modificationTimeUnixTimeInMs": now_ms,
        })
        no_step.pop("debugData", None)
        self._set_step_param(no_step, "ScriptName", "Siemplify_Case Comment")
        self._set_step_param(no_step, "ScriptParametersEntityFields", json.dumps({"Comment": "AI-drafted containment declined by analyst."}))
        self._set_step_param(no_step, "SelectedScopeName", "All entities")
        steps_out.append(no_step)
        rels_out.append({"fromStep": q_id, "toStep": no_id, "condition": "2", "destinationActionStatus": "FAULTED"})

        payload = dict(shell, steps=steps_out, stepsRelations=rels_out)
        saved = self.adapter.save_playbook(payload)
        new_id = (saved.get("payload") or saved).get("identifier") or pb_id
        verified = self.adapter.get_playbook_full_info(new_id)
        return {
            "status": "CREATED_DISABLED",
            "identifier": new_id,
            "name": verified.get("name") or clean_name,
            "category": verified.get("categoryName") or resolved_cat_name,
            "environment": env,
            "is_enabled": bool(verified.get("isEnabled", False)),
            "steps_count": len(verified.get("steps") or []),
        }

    def execute(
        self,
        case_id: str,
        model: str = "gemini-2.5-flash",
        include_unconfigured_instances: bool = True,
        max_playbooks_to_inspect: int = 5,
        create_draft_playbook: bool = False,
        draft_category_name: str = "Cymbal",
    ) -> Dict[str, Any]:
        """Generates a grounded dynamic response plan + existing playbook match for a SOAR case."""
        cid = str(case_id).strip().split("/")[-1]
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        # 1. Gather case, alerts, entities, and TINA investigations
        case = self.adapter.get_case(cid)
        env = case.get("environment") or "Default Environment"
        case_title = case.get("displayName") or f"Case {cid}"

        alerts_raw = self.adapter.list_case_alerts(cid) or []
        alerts_summary: List[Dict[str, Any]] = []
        rule_generators: List[str] = []
        tina_summaries: List[Dict[str, Any]] = []
        entities_map: Dict[Tuple[str, str], Dict[str, Any]] = {}

        for a in alerts_raw[:8]:
            rg = a.get("ruleGenerator") or a.get("displayName") or ""
            if rg:
                rule_generators.append(rg)
            tid = a.get("ticketId") or ""
            aname = a.get("name") or ""
            alerts_summary.append({
                "alert_id": aname.split("/")[-1] if aname else "",
                "display_name": a.get("displayName") or rg,
                "rule_generator": rg,
                "ticket_id": tid,
                "status": a.get("status"),
            })
            if aname:
                try:
                    for ent in (self.adapter.list_alert_entities(aname) or [])[:25]:
                        ident = str(ent.get("identifier") or "").strip()
                        if not ident:
                            continue
                        etype = _infer_entity_type(ident, str(ent.get("entityType") or ent.get("type") or ""))
                        key = (ident.lower(), etype)
                        if key not in entities_map:
                            entities_map[key] = {
                                "identifier": ident,
                                "type": etype,
                                "is_internal": ent.get("isInternal"),
                                "is_suspicious": ent.get("isSuspicious"),
                            }
                except Exception:
                    pass
            if tid:
                try:
                    inv = self.adapter.get_alert_latest_investigation(tid)
                    if inv and inv.get("summary"):
                        tina_summaries.append({
                            "ticket_id": tid,
                            "investigation_id": str(inv.get("name", "")).split("/")[-1],
                            "verdict": inv.get("verdict"),
                            "confidence": inv.get("confidence"),
                            "summary": str(inv.get("summary"))[:900],
                        })
                except Exception:
                    pass

        entities = list(entities_map.values())

        # 2. Discover environment-scoped remediation actions & matching playbooks
        catalog, catalog_lookup = self._discover_remediation_catalog(
            env=env,
            include_unconfigured=include_unconfigured_instances,
        )
        candidate_playbooks = self._discover_matching_playbooks(
            env=env,
            case_title=case_title,
            rule_generators=rule_generators,
            max_inspect=max_playbooks_to_inspect,
        )

        # 3. Build compact, strictly grounded Gemini prompt
        prompt_payload = {
            "case": {
                "case_id": cid,
                "display_name": case_title,
                "environment": env,
                "priority": case.get("priority"),
                "stage": case.get("stage"),
                "status": case.get("status"),
            },
            "alerts": alerts_summary,
            "entities": entities[:30],
            "tina_investigations": tina_summaries[:4],
            "available_remediation_actions": [
                {
                    "integration": c["integration"],
                    "action_name": c["action_name"],
                    "description": c["description"],
                    "entity_types": c["entity_types"],
                    "instance_name": c["instance_name"],
                    "configured": c["configured"],
                }
                for c in catalog
            ],
            "existing_playbooks_in_environment": candidate_playbooks,
        }

        prompt = (
            "You are a senior Google SecOps SOAR Response Architect.\n"
            "Given the case context, TINA investigation findings, available SOAR remediation actions "
            "installed in this exact environment, and existing SOAR playbooks, return a JSON object with:\n"
            "{\n"
            '  "threat_classification": "concise attack category (cover identity, SaaS, cloud IAM, edge/firewall, EDR, OT — never punt to Other)",\n'
            '  "summary": "2-3 sentence executive response rationale",\n'
            '  "existing_playbook_recommendation": {\n'
            '    "match_level": "FULL_MATCH | PARTIAL_MATCH | NO_MATCH",\n'
            '    "recommended_playbook_name": "exact playbook name from existing_playbooks_in_environment or null",\n'
            '    "recommended_playbook_id": "exact identifier or null",\n'
            '    "rationale": "why this playbook matches or why none matches",\n'
            '    "coverage_gaps": ["containment steps not covered by the recommended playbook"],\n'
            '    "should_create_draft_playbook": true/false,\n'
            '    "suggested_draft_playbook_name": "name if should_create_draft_playbook is true else null"\n'
            "  },\n"
            '  "dynamic_response_actions": [\n'
            "    {\n"
            '      "step_order": 1,\n'
            '      "integration": "MUST exactly match an integration in available_remediation_actions",\n'
            '      "action_name": "MUST exactly match an action_name for that integration in available_remediation_actions",\n'
            '      "target_scope": "All IP addresses | All hostnames | All users | All file hashes | All entities",\n'
            '      "target_entities": ["specific entity identifiers from entities"],\n'
            '      "parameters": {"param": "value"},\n'
            '      "risk_level": "LOW | MEDIUM | HIGH",\n'
            '      "reversibility": "REVERSIBLE | PARTIALLY_REVERSIBLE | IRREVERSIBLE",\n'
            '      "rationale": "concise evidence-backed reason"\n'
            "    }\n"
            "  ],\n"
            '  "missing_capabilities": ["needed containment actions not available in available_remediation_actions"],\n'
            '  "safety_notes": ["human-approval, OT, or blast-radius precautions"]\n'
            "}\n"
            "Rules:\n"
            "1. ONLY propose actions whose exact (integration, action_name) pair appears in available_remediation_actions.\n"
            "2. Never propose blocking internal RFC1918 IPs or benign OS binaries. Scope IP blocks to external attacker IPs only.\n"
            "3. Prefer the minimum high-impact containment set (2-5 actions) ordered safely (e.g. kill/revoke before isolate).\n"
            "4. Return ONLY valid JSON.\n\n"
            f"INPUT:\n{json.dumps(prompt_payload, separators=(',', ':'))}"
        )

        plan, llm_meta = self._call_gemini(prompt, model=model)

        # 4. Deterministic post-validation against real environment catalog
        validated_actions: List[Dict[str, Any]] = []
        rejected_hallucinations: List[Dict[str, Any]] = []
        for act in plan.get("dynamic_response_actions") or []:
            ig = str(act.get("integration") or "").strip()
            an = str(act.get("action_name") or "").strip()
            match = catalog_lookup.get((ig, an))
            if match is None:
                rejected_hallucinations.append({"integration": ig, "action_name": an})
                continue
            enriched = dict(act)
            enriched["instance_id"] = match["instance_id"]
            enriched["instance_name"] = match["instance_name"]
            enriched["instance_configured"] = match["configured"]
            validated_actions.append(enriched)

        pb_rec = plan.get("existing_playbook_recommendation") or {}
        draft_playbook_result: Optional[Dict[str, Any]] = None
        if create_draft_playbook:
            suggested_pb_name = pb_rec.get("suggested_draft_playbook_name") or f"{plan.get('threat_classification') or case_title} Containment"
            draft_playbook_result = self._create_draft_playbook(
                env=env,
                case_title=case_title,
                rule_generators=rule_generators,
                suggested_name=suggested_pb_name,
                actions=validated_actions,
                category_name=draft_category_name,
            )

        return {
            "status": "SUCCESS",
            "generated_at_utc": now_str,
            "case_id": cid,
            "case_display_name": case_title,
            "environment": env,
            "alerts_count": len(alerts_raw),
            "entities_count": len(entities),
            "tina_investigations_used": len(tina_summaries),
            "available_remediation_actions_count": len(catalog),
            "candidate_playbooks_inspected": len(candidate_playbooks),
            "threat_classification": plan.get("threat_classification"),
            "summary": plan.get("summary"),
            "existing_playbook_recommendation": pb_rec,
            "dynamic_response_actions": validated_actions,
            "rejected_hallucinated_actions": rejected_hallucinations,
            "missing_capabilities": plan.get("missing_capabilities") or [],
            "safety_notes": plan.get("safety_notes") or [],
            "draft_playbook": draft_playbook_result,
            "llm_metadata": llm_meta,
        }
