"""SOC metrics (``soc.metrics``): configurable MTTx KPIs from SOAR case and case-history data."""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

OUTCOMES = ("TRUE_POSITIVE", "BENIGN", "FALSE_POSITIVE")


@dataclass
class MttxDefinitions:
    """How each KPI is measured. Defaults follow the recommended stages and outcome tags.

    - ``first_action_activities``: case-history activities that count as the first action
      (MTTA end, MTTC/MTTR start). Default: the first ``STAGE_CHANGE`` after creation.
    - ``contained_stages``: entering any of these stages means contained (MTTC). Only
      stages that exist in the tenant are used; none found means MTTC is skipped.
    - ``resolved_stages`` and ``resolved_on_close``: entering one of these stages, or the
      case being closed, means resolved (MTTR); whichever happens first.
    - ``outcome_tags``: case tag -> outcome (TRUE_POSITIVE, BENIGN, FALSE_POSITIVE).
      Matching ignores case, spacing and dash style.
    - ``outcome_from_closure``: optional closure reason -> outcome, for tenants that record
      outcome at closure instead of with tags. Used only when no outcome tag matches.
    """

    first_action_activities: List[str] = field(default_factory=lambda: ["STAGE_CHANGE"])
    contained_stages: List[str] = field(default_factory=lambda: ["Containment", "Contain"])
    resolved_stages: List[str] = field(default_factory=lambda: ["Closed", "Close"])
    resolved_on_close: bool = True
    outcome_tags: Dict[str, str] = field(default_factory=lambda: {
        "True Positive": "TRUE_POSITIVE",
        "True Positive - Benign": "BENIGN",
        "False Positive": "FALSE_POSITIVE",
    })
    outcome_from_closure: Dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_value(cls, value: Any) -> "MttxDefinitions":
        """Defaults, a ``MttxDefinitions``, or a dict of overrides (unknown keys raise)."""
        if value is None:
            return cls()
        if isinstance(value, cls):
            return value
        if not isinstance(value, dict):
            raise ValueError("definitions must be a dict of overrides or MttxDefinitions.")
        known = set(cls.__dataclass_fields__)
        unknown = sorted(set(value) - known)
        if unknown:
            raise ValueError(f"Unknown definition keys {unknown}; valid keys: {sorted(known)}.")
        out = cls(**value)
        for mapping in (out.outcome_tags, out.outcome_from_closure):
            bad = {k: v for k, v in mapping.items() if v not in OUTCOMES}
            if bad:
                raise ValueError(f"Outcomes must be one of {list(OUTCOMES)}; got {bad}.")
        return out


@dataclass
class KpiStat:
    """One KPI over the cases that have the events it needs. Seconds."""

    name: str
    definition: str
    count: int = 0
    eligible: int = 0
    completion_rate: Optional[float] = None  # count / eligible
    median_s: Optional[float] = None
    p90_s: Optional[float] = None
    mean_s: Optional[float] = None
    skipped: Optional[str] = None  # why the KPI was not computed


@dataclass
class RuleSignal:
    """Outcome counts for the cases a detection rule contributed alerts to."""

    rule: str
    cases: int = 0
    true_positive: int = 0
    benign: int = 0
    false_positive: int = 0
    unknown: int = 0
    signal_ratio: Optional[float] = None  # (TP + benign) / cases with a known outcome


@dataclass
class CaseMetrics:
    """Per-case timings (seconds) and attributes; ``None`` when the needed events are missing."""

    case_id: str
    created: Optional[int] = None
    environment: str = ""
    priority: str = ""
    status: str = ""
    outcome: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    rules: List[str] = field(default_factory=list)
    closure_reason: str = ""
    root_cause: str = ""
    closed_action: str = ""
    mttd: Optional[int] = None
    mtta: Optional[int] = None
    mttc: Optional[int] = None
    mttr: Optional[int] = None
    ingest_latency: Optional[int] = None
    reopens: int = 0
    sla_breaches: int = 0


@dataclass
class SocMetrics:
    """``soc.metrics``: KPIs for cases created in the window, with definitions and caveats."""

    window_days: int
    start_time: str
    end_time: str
    # Cases are those created in [start_time, end_time); their actions are counted up to
    # observed_until (the run time), so a past week's figures keep maturing as cases close.
    observed_until: str = ""
    definitions: Dict[str, Any] = field(default_factory=dict)
    filters: Dict[str, Any] = field(default_factory=dict)
    cases: int = 0
    kpis: Dict[str, KpiStat] = field(default_factory=dict)
    by_priority: Dict[str, Dict[str, KpiStat]] = field(default_factory=dict)
    by_outcome: Dict[str, int] = field(default_factory=dict)
    by_environment: Dict[str, int] = field(default_factory=dict)
    volume: Dict[str, Any] = field(default_factory=dict)
    automation: Dict[str, Any] = field(default_factory=dict)
    closure_mix: List[Dict[str, Any]] = field(default_factory=list)
    sla: Dict[str, Any] = field(default_factory=dict)
    workload: List[Dict[str, Any]] = field(default_factory=list)
    rule_signal: List[RuleSignal] = field(default_factory=list)
    google_reference: Dict[str, KpiStat] = field(default_factory=dict)
    validation: Dict[str, Any] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)
    queries: Dict[str, str] = field(default_factory=dict)
    case_metrics: List[CaseMetrics] = field(default_factory=list)
    duration_s: float = 0.0
