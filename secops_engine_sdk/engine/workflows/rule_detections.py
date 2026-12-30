"""Detection records of a custom rule (``legacy:legacySearchDetections``)."""

import re
from typing import Any, Dict, List, Optional

from secops_engine_sdk.engine.domain import RuleDetection, RuleDetectionBatch
from secops_engine_sdk.engine.parsing import parse_timestamp

ALERT_STATES = ("ALERTING", "NOT_ALERTING")
LIST_BASES = ("DETECTION_TIME", "CREATED_TIME")
SERVER_MAX_PAGE_SIZE = 100

_RULE_ID_RE = re.compile(r"^ru_[0-9a-fA-F-]{36}(@(v_\d+_\d+|-))?$")


def normalize_custom_rule_id(rule_id: str) -> str:
    """Returns ``ru_<uuid>[@v_..|@-]`` from an ID or ``.../rules/<id>`` resource name.

    Curated ``ur_`` IDs are rejected: this endpoint answers them with HTTP 400.
    """
    if not isinstance(rule_id, str) or not rule_id.strip():
        raise ValueError("rule_id is required (ru_<uuid>, optionally @v_<s>_<ns> or @-).")
    rid = rule_id.strip()
    if "/rules/" in rid:
        rid = rid.split("/rules/", 1)[1]
    elif "/curatedRules/" in rid:
        rid = rid.split("/curatedRules/", 1)[1]
    if rid.startswith("ur_"):
        raise ValueError(
            f"'{rule_id}' is a curated rule; legacySearchDetections only serves custom rules (ru_)."
        )
    if not _RULE_ID_RE.match(rid):
        raise ValueError(f"Invalid custom rule ID '{rule_id}': expected ru_<uuid>, optionally @v_<s>_<ns> or @-.")
    return rid


def _kv(items: Any) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for item in items if isinstance(items, list) else []:
        if isinstance(item, dict) and item.get("key") is not None:
            out[str(item["key"])] = str(item.get("value", ""))
    return out


def _split_csv(values: List[str]) -> List[str]:
    seen: List[str] = []
    for value in values:
        for part in value.split(","):
            part = part.strip()
            if part and part not in seen:
                seen.append(part)
    return seen


def parse_rule_detection(raw: Dict[str, Any], include_events: bool = False) -> RuleDetection:
    inner_list = raw.get("detection")
    inner = inner_list[0] if isinstance(inner_list, list) and inner_list and isinstance(inner_list[0], dict) else {}
    labels: Dict[str, List[str]] = {}
    for item in inner.get("ruleLabels") or []:
        if isinstance(item, dict) and item.get("key") is not None:
            labels.setdefault(str(item["key"]), []).append(str(item.get("value", "")))
    outcomes = _kv(inner.get("outcomes"))
    try:
        risk = int(outcomes["risk_score"]) if outcomes.get("risk_score", "").strip() else None
    except ValueError:
        risk = None
    window = raw.get("timeWindow") if isinstance(raw.get("timeWindow"), dict) else {}
    tactics = _split_csv(labels.get("mitre_attack_tactic", []) + labels.get("tactic", []))
    techniques = _split_csv(labels.get("mitre_attack_technique", []) + labels.get("technique", []))
    raw_out = raw if include_events else {k: v for k, v in raw.items() if k != "collectionElements"}
    return RuleDetection(
        detection_id=str(raw.get("id", "")),
        rule_id=str(inner.get("ruleId", "")),
        rule_name=str(inner.get("ruleName", "")),
        rule_version=str(inner.get("ruleVersion", "")),
        rule_type=str(inner.get("ruleType", "")),
        severity=str(inner.get("severity", "")),
        alert_state=str(inner.get("alertState", "")),
        detection_type=str(raw.get("type", "")),
        detection_time=parse_timestamp(raw.get("detectionTime")),
        created_time=parse_timestamp(raw.get("createdTime")),
        window_start=parse_timestamp(window.get("startTime")),
        window_end=parse_timestamp(window.get("endTime")),
        description=str(inner.get("description", "")),
        risk_score=risk,
        detection_fields=_kv(inner.get("detectionFields")),
        outcomes=outcomes,
        labels=labels,
        mitre_tactics=tactics,
        mitre_techniques=techniques,
        url=str(inner.get("urlBackToProduct", "")),
        collection_elements=list(raw.get("collectionElements") or []) if include_events else None,
        raw=raw_out,
    )


class ListRuleDetectionsWorkflow:
    """Lists a custom rule's detections with typed filters, bounded paging and compact records."""

    MAX_PAGES = 100

    def __init__(self, adapter: Any):
        self.adapter = adapter

    def execute(
        self,
        rule_id: str,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        list_basis: Optional[str] = None,
        alert_state: Optional[str] = None,
        include_events: bool = False,
        max_results: int = 100,
    ) -> RuleDetectionBatch:
        rid = normalize_custom_rule_id(rule_id)
        if not isinstance(max_results, int) or isinstance(max_results, bool) or max_results < 1:
            raise ValueError(f"max_results must be a positive integer, got {max_results!r}")
        if alert_state is not None:
            alert_state = str(alert_state).strip().upper()
            if alert_state not in ALERT_STATES:
                raise ValueError(f"alert_state must be one of {ALERT_STATES}, got {alert_state!r}")
        if list_basis is not None:
            list_basis = str(list_basis).strip().upper()
            if list_basis not in LIST_BASES:
                raise ValueError(f"list_basis must be one of {LIST_BASES}, got {list_basis!r}")
        elif start_time or end_time:
            list_basis = "DETECTION_TIME"

        page_size = min(SERVER_MAX_PAGE_SIZE, max_results)
        detections: List[RuleDetection] = []
        token: Optional[str] = None
        pages = 0
        truncated = False
        while pages < self.MAX_PAGES:
            res = self.adapter.list_rule_detections(
                rule_id=rid,
                start_time=start_time,
                end_time=end_time,
                list_basis=list_basis,
                alert_state=alert_state,
                page_size=page_size,
                page_token=token,
            )
            pages += 1
            raw_items = res.get("detections", [])
            if not isinstance(raw_items, list):
                raise ValueError(f"Unexpected 'detections' type in response: {type(raw_items).__name__}")
            for raw in raw_items:
                if len(detections) >= max_results:
                    truncated = True
                    break
                if isinstance(raw, dict):
                    detections.append(parse_rule_detection(raw, include_events=include_events))
            token = res.get("nextPageToken") or None
            if truncated or not token:
                break
            if len(detections) >= max_results:
                truncated = True
                break
        else:
            truncated = bool(token)

        return RuleDetectionBatch(
            detections=detections,
            rule_id=rid,
            start_time=start_time,
            end_time=end_time,
            list_basis=list_basis,
            alert_state=alert_state,
            events_included=include_events,
            truncated=truncated,
            provenance={
                "endpoint": "legacy:legacySearchDetections",
                "pages": pages,
                "page_size": page_size,
            },
        )
