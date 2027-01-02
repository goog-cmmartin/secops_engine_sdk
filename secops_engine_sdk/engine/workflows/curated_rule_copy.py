"""Curated rule copies (``content_hub.rule.get``, ``rule.curated_copy.*``).

Verified on gus-sdl (2027-01-02):
- Curated rules (``ur_``) have no retrohunt route on v1, v1beta or v1alpha (404).
- Content Hub ``featuredContentRules`` lists 6,015 curated rules; 5,897 carry ``ruleText``,
  118 are ``ruleTextHidden``. Its catalogue is wider than ``curatedRules`` (717).
- Custom rules allow at most 20 outcome variables; 2,958 visible curated rules have more. The
  pruner (``yaral_outcome_prune``) handled 2,948 of them; 10 need more than 20 just for the
  condition, risk score and suppression key, and are refused.

A copy is named ``curated_copy_<rule name>`` and carries its source in ``meta``
(``curated_copy_source``, ``curated_copy_source_updated``), so it is found again and reused.
Copies are kept disabled (not live, not alerting): no rule quota is used, and retrohunts of a
non-alerting rule raise no alerts.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, List, Optional

from secops_engine_sdk.engine.domain.curated_copy import (
    ContentHubRule,
    CuratedCopy,
    CuratedCopyPlan,
    CuratedCopyRetrohunt,
)
from secops_engine_sdk.engine.workflows.yaral_outcome_prune import prune_outcomes, section_bounds

COPY_PREFIX = "curated_copy_"
META_SOURCE = "curated_copy_source"
META_UPDATED = "curated_copy_source_updated"
_RULE_NAME_RE = re.compile(r"^(\s*rule\s+)([A-Za-z_][A-Za-z0-9_]*)(\s*\{)", re.M)
_META_VAL = r'^\s*{key}\s*=\s*"([^"]*)"'
MAX_ATTACH = 100


def map_content_hub_rule(fr: dict) -> ContentHubRule:
    meta, rset, content = fr.get("contentMetadata") or {}, fr.get("ruleSet") or {}, fr.get("curatedRuleContent") or {}
    return ContentHubRule(
        rule_id=str(meta.get("id") or ""), title=meta.get("displayName", ""), rule_set_id=rset.get("id", ""),
        rule_set=rset.get("displayName", ""), precision=str(content.get("precision") or "").upper(),
        severity=fr.get("severity", ""), logic_visible=not bool(fr.get("ruleTextHidden")) and bool(fr.get("ruleText")),
        live_status_enabled=fr.get("liveStatusEnabled"), update_time=meta.get("updateTime", ""),
        author=meta.get("author", ""), categories=list(meta.get("categories") or []),
        tactics=[t.get("id", "") for t in content.get("tactics") or []],
        techniques=[t.get("id", "") for t in content.get("techniques") or []],
        rule_text=fr.get("ruleText", "") or "", raw=fr)


def copy_name_for(rule_text: str) -> str:
    m = _RULE_NAME_RE.search(rule_text)
    if not m:
        raise ValueError("Rule text has no 'rule <name> {' header.")
    name = m.group(2)
    return name if name.startswith(COPY_PREFIX) else COPY_PREFIX + name


def meta_value(rule_text: str, key: str) -> str:
    m = re.search(_META_VAL.format(key=re.escape(key)), rule_text, re.M)
    return m.group(1) if m else ""


def build_copy_text(source: ContentHubRule, now: Optional[datetime] = None) -> str:
    """Renames the rule and records the source in ``meta`` (no pruning)."""
    text = source.rule_text
    name = copy_name_for(text)
    text = _RULE_NAME_RE.sub(lambda m: f"{m.group(1)}{name}{m.group(3)}", text, count=1)
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = text.split("\n")
    bounds = section_bounds(lines)
    extra = [f'{META_SOURCE} = "{source.rule_id}"', f'{META_UPDATED} = "{source.update_time}"',
             f'curated_copy_created = "{stamp}"']
    if "meta" in bounds:
        start, end = bounds["meta"]
        body = [ln for ln in lines[start:end] if ln.strip()]
        indent = re.match(r"^(\s*)", body[0]).group(1) if body else "    "  # type: ignore[union-attr]
        kept = [ln for ln in lines[start:end] if not re.match(r"^\s*curated_copy_\w+\s*=", ln)]
        lines = lines[:start] + [indent + e for e in extra] + kept + lines[end:]
    else:
        m = next(i for i, ln in enumerate(lines) if _RULE_NAME_RE.match(ln))
        lines = lines[:m + 1] + ["  meta:"] + ["    " + e for e in extra] + lines[m + 1:]
    return "\n".join(lines)


class CuratedRuleCopyWorkflow:
    """Content Hub logic -> disabled custom rule copy -> retrohunt -> optional case attachment."""

    def __init__(self, engine: Any, now=lambda: datetime.now(timezone.utc)):
        self.engine = engine
        self.now = now

    # -- reads ---------------------------------------------------------------------------------

    def get_content_hub_rule(self, rule_id: str) -> ContentHubRule:
        rid = str(rule_id or "").strip()
        if not rid.lower().startswith("ur_"):
            raise ValueError(f"Expected a curated rule ID (ur_...), got {rule_id!r}.")
        return map_content_hub_rule(self.engine.adapter.get_featured_content_rule(rid))

    def find_copy(self, source_rule_id: str, copy_name: str) -> Optional[Any]:
        """The existing custom rule copying ``source_rule_id`` (by name, confirmed by meta)."""
        rules = self.engine.list_rules(all_pages=True)
        for r in rules.rules:
            if r.display_name == copy_name:
                detail = self.engine.get_rule(r.name.split("/")[-1], view="FULL")
                if meta_value(detail.text, META_SOURCE).lower() == source_rule_id.lower():
                    return detail
        return None

    def prepare(self, rule_id: str, keep_outcomes: Optional[List[str]] = None, verify: bool = True,
                check_existing: bool = True) -> CuratedCopyPlan:
        src = self.get_content_hub_rule(rule_id)
        plan = CuratedCopyPlan(source=src)
        if not src.logic_visible:
            plan.blocked = "Content Hub hides this rule's logic (ruleTextHidden): it cannot be copied or retrohunted."
            return plan
        plan.copy_name = copy_name_for(src.rule_text)
        pruned = prune_outcomes(build_copy_text(src, self.now()), keep=keep_outcomes or [])
        plan.outcome_total, plan.prunable = pruned.total, pruned.prunable
        if not pruned.prunable:
            plan.blocked = f"Outcome section cannot be pruned to 20: {pruned.reason}"
            return plan
        plan.rule_text, plan.outcome_dropped = pruned.text, pruned.dropped
        if verify:
            v = self.engine.verify_rule(plan.rule_text)
            plan.compiles = bool(v.success)
            plan.compile_errors = [d.message for d in v.diagnostics]
            if not v.success:
                plan.blocked = "The copy does not compile as a custom rule: " + "; ".join(plan.compile_errors[:3])
        if check_existing:
            existing = self.find_copy(src.rule_id, plan.copy_name)
            if existing:
                plan.existing_rule_id = existing.name.split("/")[-1]
                plan.existing_source_updated = meta_value(existing.text, META_UPDATED)
                plan.outdated = bool(src.update_time and plan.existing_source_updated
                                     and src.update_time > plan.existing_source_updated)
        return plan

    # -- writes --------------------------------------------------------------------------------

    def create(self, rule_id: str, keep_outcomes: Optional[List[str]] = None, update: bool = False,
               confirm: bool = False) -> CuratedCopy:
        if not confirm:
            raise ValueError("Creating a custom rule copy writes to the tenant; pass confirm=True.")
        plan = self.prepare(rule_id, keep_outcomes=keep_outcomes)
        if plan.blocked:
            raise ValueError(f"{plan.source.rule_id}: {plan.blocked}")
        notes: List[str] = []
        created = updated = False
        if plan.existing_rule_id:
            rid = plan.existing_rule_id
            if plan.outdated and update:
                self.engine.patch_rule(rid, plan.rule_text)
                updated = True
                notes.append(f"Updated: Content Hub changed on {plan.source.update_time} "
                             f"(copy made from {plan.existing_source_updated}).")
            elif plan.outdated:
                notes.append("Content Hub has a newer version than this copy; pass update=True to refresh it.")
            else:
                notes.append("Reused the existing copy.")
        else:
            rid = self.engine.create_rule(plan.rule_text).name.split("/")[-1]
            created = True
        dep = self.engine.update_rule_deployment(rid, enabled=False, alerting=False)
        if plan.outcome_dropped:
            notes.append(f"Dropped {len(plan.outcome_dropped)} of {plan.outcome_total} outcome variables "
                         "(custom rules allow 20).")
        return CuratedCopy(source_rule_id=plan.source.rule_id, rule_id=rid, copy_name=plan.copy_name, created=created,
                           updated=updated, enabled=getattr(dep, "enabled", None), alerting=getattr(dep, "alerting", None),
                           outcome_dropped=plan.outcome_dropped, notes=notes)

    def retrohunt(self, rule_id: str, hours: Optional[float] = None, start_time: Optional[datetime] = None,
                  end_time: Optional[datetime] = None, attach_to_case: Optional[str] = None,
                  keep_outcomes: Optional[List[str]] = None, wait_s: int = 300, confirm: bool = False) -> CuratedCopyRetrohunt:
        """Creates or reuses the copy, retrohunts it, and optionally attaches its detections to a case."""
        if not confirm:
            raise ValueError("This creates or reuses a custom rule and runs a retrohunt; pass confirm=True.")
        copy = self.create(rule_id, keep_outcomes=keep_outcomes, confirm=True)
        out = CuratedCopyRetrohunt(copy=copy)
        if copy.alerting:
            raise RuntimeError(f"Copy {copy.rule_id} is alerting; refusing to retrohunt (it could raise alerts).")
        res = self.engine.run_retrohunt(copy.rule_id, hours=hours, start_time=start_time, end_time=end_time,
                                        confirm=True, wait_s=wait_s)
        out.retrohunt = res
        rh = res.retrohunt
        if rh.state != "DONE":
            out.notes.append(f"Retrohunt {rh.retrohunt_id} is {rh.state or 'not done'}; list the copy's detections "
                             "later (rule.detections.list) and attach them then.")
            return out
        start = rh.process_start.strftime("%Y-%m-%dT%H:%M:%SZ") if rh.process_start else None
        end = rh.process_end.strftime("%Y-%m-%dT%H:%M:%SZ") if rh.process_end else None
        batch = self.engine.list_rule_detections(f"{copy.rule_id}@-", start_time=start, end_time=end,
                                                 max_results=MAX_ATTACH)
        out.detection_ids = [d.detection_id for d in batch.detections if d.detection_id]
        out.detections_truncated = bool(batch.truncated)
        if attach_to_case and out.detection_ids:
            self.engine.attach_case_evidence(str(attach_to_case), out.detection_ids,
                                             default_evidence_type="EVIDENCE_TYPE_DETECTION")
            out.attached_case_id, out.attached = str(attach_to_case), len(out.detection_ids)
            if out.detections_truncated:
                out.notes.append(f"Attached the first {MAX_ATTACH} detections; more exist.")
        elif attach_to_case:
            out.notes.append("No detections in the window; nothing attached.")
        return out
