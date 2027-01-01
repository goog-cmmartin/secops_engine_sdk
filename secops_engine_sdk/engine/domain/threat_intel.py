"""Emerging Threats domain: GTI threat collections, tenant impact, coverage and IOCs."""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional


@dataclass
class ThreatCollection:
    """A GTI campaign, report or operation (an Emerging Threats entry).

    Three IDs exist: ``gti_id`` (``campaign--<uuid>``, used by match metadata and coverage),
    ``aliases`` (``CAMP.26.273``, used by threat hunts) and ``name`` (the resource name).
    """

    gti_id: str
    name: str
    display_name: str
    collection_type: str
    description: str = ""
    aliases: List[str] = field(default_factory=list)
    targeted_industries: List[str] = field(default_factory=list)
    targeted_regions: List[str] = field(default_factory=list)
    associations: List[str] = field(default_factory=list)
    create_time: Optional[datetime] = None
    update_time: Optional[datetime] = None
    executive_summary: str = ""
    # Full report text (reports only; 7-50 KB seen). Empty unless requested.
    content: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ThreatCollectionBatch:
    collections: List[ThreatCollection] = field(default_factory=list)
    filter_used: str = ""
    truncated: bool = False
    provenance: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ThreatCollectionFilter:
    """One Emerging Threats filter (for example Targeted Industries) and its valid values."""

    display_name: str
    key: str
    values: List[Dict[str, str]] = field(default_factory=list)  # [{"value", "display_name"}]


@dataclass
class AffectedEntity:
    """A tenant asset or user involved in a collection's IOC matches, with UEBA risk."""

    entity_type: str
    indicators: Dict[str, List[str]] = field(default_factory=dict)  # e.g. {"ip": [...], "hostname": [...]}
    risk_score: Optional[int] = None
    detections_count: Optional[int] = None
    first_detection_time: Optional[str] = None
    last_detection_time: Optional[str] = None
    risk_detail_uri: Optional[str] = None
    matched_iocs: List[str] = field(default_factory=list)
    log_types: List[str] = field(default_factory=list)


@dataclass
class CollectionTenantImpact:
    gti_id: str
    ioc_matches: int = 0
    affected_entities: List[AffectedEntity] = field(default_factory=list)
    entities_total: Optional[int] = None
    error: Optional[str] = None


@dataclass
class CoverageRule:
    rule_id: str
    title: str = ""
    severity: str = ""
    tactics: List[str] = field(default_factory=list)
    techniques: List[str] = field(default_factory=list)
    error: Optional[str] = None


@dataclass
class CollectionCoverage:
    gti_id: str
    rules: List[CoverageRule] = field(default_factory=list)
    error: Optional[str] = None


@dataclass
class IocRecord:
    """A GTI indicator of compromise."""

    value: str
    ioc_type: str
    name: str = ""
    source_feed: str = ""
    associations: List[Dict[str, Any]] = field(default_factory=list)
    discovery_time: Optional[str] = None
    last_update_time: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class IocFindResult:
    """Bulk lookup result, matched by indicator value (the API does not keep request order)."""

    found: Dict[str, IocRecord] = field(default_factory=dict)
    not_found: List[str] = field(default_factory=list)
    unsupported: Dict[str, str] = field(default_factory=dict)  # value -> reason


@dataclass
class IocAssociation:
    """A GTI threat actor or malware family."""

    association_id: str
    association_type: str
    display_name: str
    description: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)
