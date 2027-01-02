"""Curated rule copies: Content Hub logic copied into disabled custom rules so they can be retrohunted."""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from secops_engine_sdk.engine.domain.retrohunts import RetrohuntResult


@dataclass
class ContentHubRule:
    """A curated rule as Content Hub publishes it (``featuredContentRules``).

    ``rule_text`` is empty when ``logic_visible`` is False (``ruleTextHidden``): about 2% of rules.
    """

    rule_id: str
    title: str
    rule_set_id: str = ""
    rule_set: str = ""
    precision: str = ""
    severity: str = ""
    logic_visible: bool = False
    live_status_enabled: Optional[bool] = None
    update_time: str = ""
    author: str = ""
    categories: List[str] = field(default_factory=list)
    tactics: List[str] = field(default_factory=list)
    techniques: List[str] = field(default_factory=list)
    rule_text: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CuratedCopyPlan:
    """What ``rule.curated_copy.prepare`` would create: renamed, annotated, pruned, verified text."""

    source: ContentHubRule
    copy_name: str = ""
    rule_text: str = ""
    compiles: Optional[bool] = None
    compile_errors: List[str] = field(default_factory=list)
    outcome_total: int = 0
    outcome_dropped: List[str] = field(default_factory=list)
    prunable: bool = True
    existing_rule_id: str = ""  # a copy of this source already exists
    existing_source_updated: str = ""
    outdated: bool = False  # Content Hub changed since the existing copy was made
    blocked: str = ""  # why no copy can be made


@dataclass
class CuratedCopy:
    """A created or reused copy: a custom rule kept disabled (not live, not alerting)."""

    source_rule_id: str
    rule_id: str
    copy_name: str
    created: bool = False
    updated: bool = False
    enabled: Optional[bool] = None
    alerting: Optional[bool] = None
    outcome_dropped: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)


@dataclass
class CuratedCopyRetrohunt:
    """A retrohunt of a curated copy, the detections it found, and any case attachment."""

    copy: CuratedCopy
    retrohunt: Optional[RetrohuntResult] = None
    detection_ids: List[str] = field(default_factory=list)
    detections_truncated: bool = False
    attached_case_id: str = ""
    attached: int = 0
    notes: List[str] = field(default_factory=list)
