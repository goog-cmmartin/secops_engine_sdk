"""Engine mixin: Emerging Threats (GTI threat collections), coverage and IOCs."""

from datetime import datetime
from typing import List, Optional

from secops_engine_sdk.engine.domain.threat_intel import (
    CollectionCoverage,
    CollectionTenantImpact,
    EmergingThreatsAssessment,
    IocAssociation,
    IocFindResult,
    IocRecord,
    ThreatCollection,
    ThreatCollectionBatch,
    ThreatCollectionFilter,
)
from secops_engine_sdk.engine.domain.threat_hunt import ThreatHuntRun, ThreatHuntStatus
from secops_engine_sdk.engine.facade._base import capability
from secops_engine_sdk.engine.workflows.threat_hunt import DEFAULT_ENVIRONMENT, ThreatHuntWorkflow
from secops_engine_sdk.engine.workflows.emerging_threats_assess import AssessEmergingThreatsWorkflow
from secops_engine_sdk.engine.workflows.threat_intel import ThreatIntelWorkflows


class ThreatIntelMixin:
    """Emerging Threats: campaigns, reports and operations from Google Threat Intelligence."""

    _WORKFLOWS = {
        "_threat_intel_wf": lambda e: ThreatIntelWorkflows(e.adapter, get_curated_rule=e.get_curated_rule),
        "_assess_emerging_threats_wf": lambda e: AssessEmergingThreatsWorkflow(e._threat_intel_wf, e._search_cases_wf),
        "_threat_hunt_wf": lambda e: ThreatHuntWorkflow(e.adapter, e._threat_intel_wf, e._caller_identity_wf,
                                                        e.search_environments),
    }

    @capability(
        capability_id="ti.threat_hunt.run",
        name="Run Threat Hunt",
        description="Starts a Gemini threat hunt for a campaign (alias or GTI ID), threat actor, malware, MITRE technique or tool over a time window, in a SOAR environment (default 'Default Environment') as a SOAR user (default the caller). Creates a SOAR case at once; the hunt runs 1-2 hours. Returns the operation and case; poll ti.threat_hunt.get.",
        category="threat_intelligence",
        mcp_tool_name="run_threat_hunt",
        composed=False,
        side_effects=["create_case", "run_threat_hunt"],
        evidence_path="evidence/threat_intel/threat_hunt_run",
    )
    def run_threat_hunt(self, target_type: str, target: str, environment: str = DEFAULT_ENVIRONMENT,
                        soar_user: Optional[str] = None, days: int = 7, start_time: Optional[datetime] = None,
                        end_time: Optional[datetime] = None, confirm: bool = False) -> ThreatHuntRun:
        """Starts a threat hunt. ``confirm=True`` is required.

        ``target_type`` is campaign, actor, malware, technique or tool. ``environment`` is a SOAR
        environment name, ID or alias: it decides where the hunt's case is created.
        ``soar_user`` (email or GUID) defaults to the caller's SOAR user. The window is the last
        ``days`` days, or ``start_time``/``end_time`` (timezone-aware); at most 30 days, the
        SecOps limit (shorter windows focus the hunt). Waits up to 2 minutes
        for the case, not for the hunt.
        """
        return self._threat_hunt_wf.run(target_type=target_type, target=target, environment=environment,
                                        soar_user=soar_user, days=days, start_time=start_time,
                                        end_time=end_time, confirm=confirm)

    @capability(
        capability_id="ti.threat_hunt.get",
        name="Get Threat Hunt",
        description="Gets a threat hunt's state (RUNNING, SUCCEEDED, FAILED), its SOAR case and the case's alert count; a finished hunt with no alerts is reported as 'no findings'.",
        category="threat_intelligence",
        mcp_tool_name="get_threat_hunt",
        composed=False,
        kind="query",
        cardinality="single",
        evidence_path="evidence/threat_intel/threat_hunt",
    )
    def get_threat_hunt(self, operation: str) -> ThreatHuntStatus:
        """A hunt by operation ID (``th-<n>``) or resource name."""
        return self._threat_hunt_wf.get(operation)

    @capability(
        capability_id="ti.emerging_threats.assess",
        name="Assess Emerging Threats",
        description="Which Emerging Threats apply to this tenant: collections with tenant IOC matches (ranked by last sighting) plus collections created in the last N days that target the given industries or regions, each with IOC matches, affected entities (UEBA risk), existing cases, covering curated rules, an SDK-defined verdict (ACT_NOW, INVESTIGATE, GAP, COVERED, MONITOR) with a one-line reason, and suggested next steps.",
        category="threat_intelligence",
        mcp_tool_name="assess_emerging_threats",
        composed=True,
        uses=("ti.collections.list", "ti.collections.tenant_impact", "ti.collection.coverage", "case.search"),
        kind="workflow",
        evidence_path="evidence/threat_intel/assess",
    )
    def assess_emerging_threats(self, industries: Optional[List[str]] = None, regions: Optional[List[str]] = None,
                                days: int = 7, max_collections: int = 40, include_coverage: bool = True,
                                search_cases: bool = True, max_case_searches: int = 40,
                                types: Optional[List[str]] = None) -> EmergingThreatsAssessment:
        """The TI analyst's daily question: does this apply to us, are we covered, what next?

        ``industries`` and ``regions`` are Emerging Threats filter values (see
        ``list_threat_collection_filters``); without them, recent collections of any target
        are considered. Verdicts are SDK-defined; each item carries the facts and a reason.
        Matched collections (any age, any type) are ranked by when the match was last seen and
        capped by ``max_collections``; collections created in the last ``days`` days for the
        profile are always assessed (campaigns and reports; pass ``types`` to add operations).
        ``max_case_searches`` bounds the case lookups (low-QPS endpoint); it is shared
        round-robin across matched collections, and an item whose case status could not be
        checked is reported as INVESTIGATE with the reason, never as "no case found".
        """
        return self._assess_emerging_threats_wf.execute(industries=industries, regions=regions, days=days,
                                                        max_collections=max_collections,
                                                        include_coverage=include_coverage, search_cases=search_cases,
                                                        max_case_searches=max_case_searches, types=types)

    @capability(
        capability_id="ti.collections.filters",
        name="List Emerging Threats Filters",
        description="Lists the Emerging Threats filters (targeted industries and regions, source regions, threat actors, malware, tools, object types) and their valid values.",
        category="threat_intelligence",
        mcp_tool_name="list_threat_collection_filters",
        composed=False,
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/threat_intel/filters",
    )
    def list_threat_collection_filters(self) -> List[ThreatCollectionFilter]:
        """Valid filter keys and values for ``list_threat_collections`` (cached per engine)."""
        return self._threat_intel_wf.filters()

    @capability(
        capability_id="ti.collections.list",
        name="List Emerging Threats",
        description="Lists GTI campaigns, reports and operations (Emerging Threats) with typed filters validated against the tenant's filter set (types, industries, regions, source regions, actors, malware, tools, free text, tenant IOC matches) and an optional created-within-days window; newest created first, all types unless filtered; bounded by max_results.",
        category="threat_intelligence",
        mcp_tool_name="list_threat_collections",
        composed=False,
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/threat_intel/collections",
    )
    def list_threat_collections(
        self,
        types: Optional[List[str]] = None,
        industries: Optional[List[str]] = None,
        regions: Optional[List[str]] = None,
        source_regions: Optional[List[str]] = None,
        actors: Optional[List[str]] = None,
        malware: Optional[List[str]] = None,
        tools: Optional[List[str]] = None,
        text: Optional[str] = None,
        has_tenant_matches: Optional[bool] = None,
        created_within_days: Optional[int] = None,
        max_results: int = 40,
    ) -> ThreatCollectionBatch:
        """Emerging Threats entries. Values must be valid filter-set values (see
        ``list_threat_collection_filters``); unknown values raise, because the API would
        silently ignore them. ``has_tenant_matches=True`` keeps only collections with IOC
        matches in this tenant. ``created_within_days`` keeps collections created in the last
        N days (update time is not a "new" signal: about half the catalogue changes weekly).
        Without ``types`` all types are returned (campaign, report, operation); results are
        newest created first. ``max_results`` is capped at 600.
        """
        return self._threat_intel_wf.list_collections(
            max_results=max_results, created_within_days=created_within_days, text=text,
            has_tenant_matches=has_tenant_matches, types=types, industries=industries, regions=regions,
            source_regions=source_regions, actors=actors, malware=malware, tools=tools)

    @capability(
        capability_id="ti.collection.get",
        name="Get Emerging Threat",
        description="Gets one GTI campaign, report or operation by GTI ID, alias (for example CAMP.26.273) or resource name; executive summary by default, full report content on request.",
        category="threat_intelligence",
        mcp_tool_name="get_threat_collection",
        composed=False,
        kind="query",
        cardinality="single",
        evidence_path="evidence/threat_intel/collection",
    )
    def get_threat_collection(self, collection: str, include_content: bool = False) -> ThreatCollection:
        """One collection. Report content is 7-50 KB; it is returned only with ``include_content``."""
        return self._threat_intel_wf.get(collection, include_content=include_content)

    @capability(
        capability_id="ti.collections.tenant_impact",
        name="Emerging Threats Tenant Impact",
        description="For GTI collections, the number of IOC matches in this tenant and, for matched collections, the affected assets and users with UEBA risk score, detections and the matched IOCs.",
        category="threat_intelligence",
        mcp_tool_name="get_threat_collection_tenant_impact",
        composed=False,
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/threat_intel/tenant_impact",
    )
    def get_threat_collection_tenant_impact(self, collections: List[str],
                                            max_entities: int = 1000) -> List[CollectionTenantImpact]:
        """Tenant impact per collection (GTI IDs, aliases or resource names)."""
        return self._threat_intel_wf.tenant_impact(list(collections), max_entities=max_entities)

    @capability(
        capability_id="ti.collection.coverage",
        name="Emerging Threat Detection Coverage",
        description="Lists the curated detection rules that cover a GTI campaign or report, with each rule's title, severity, MITRE tactics and techniques.",
        category="threat_intelligence",
        mcp_tool_name="get_threat_collection_coverage",
        composed=True,
        uses=("curated_detections.get_rule",),
        kind="workflow",
        evidence_path="evidence/threat_intel/coverage",
    )
    def get_threat_collection_coverage(self, collection: str, resolve_rules: bool = True) -> CollectionCoverage:
        """Covering curated rules for one collection (the UI's "Rules N/N")."""
        return self._threat_intel_wf.coverage(collection, resolve_rules=resolve_rules)

    @capability(
        capability_id="ti.iocs.find",
        name="Find GTI IOCs",
        description="Bulk lookup of up to 1000 hashes (MD5, SHA1, SHA256), IP addresses and domains against Google Threat Intelligence IOCs; results matched by value, with not-found and unsupported values listed.",
        category="threat_intelligence",
        mcp_tool_name="find_iocs",
        composed=False,
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/threat_intel/iocs_find",
    )
    def find_iocs(self, values: List[str]) -> IocFindResult:
        """GTI records for indicators (types detected per value)."""
        return self._threat_intel_wf.find_iocs(list(values))

    @capability(
        capability_id="ti.ioc.get",
        name="Get GTI IOC",
        description="Gets one Google Threat Intelligence IOC by resource ID (for example GTI~IOC_TYPE_FILE_HASH_MD5~<hash>), with its associations.",
        category="threat_intelligence",
        mcp_tool_name="get_ioc",
        composed=False,
        kind="query",
        cardinality="single",
        evidence_path="evidence/threat_intel/ioc",
    )
    def get_ioc(self, ioc_id: str) -> IocRecord:
        """One IOC (IDs appear in tenant impact ``matched_iocs`` and collection records)."""
        return self._threat_intel_wf.get_ioc(ioc_id)

    @capability(
        capability_id="ti.association.get",
        name="Get Threat Actor or Malware",
        description="Gets a Google Threat Intelligence threat actor or malware family profile by association ID (for example threat-actor--<uuid>).",
        category="threat_intelligence",
        mcp_tool_name="get_ioc_association",
        composed=False,
        kind="query",
        cardinality="single",
        evidence_path="evidence/threat_intel/association",
    )
    def get_ioc_association(self, association_id: str) -> IocAssociation:
        """Threat actor or malware profile (IDs appear in ``ThreatCollection.associations``)."""
        return self._threat_intel_wf.get_association(association_id)

    @capability(
        capability_id="ti.collections.related",
        name="Related Emerging Threats",
        description="Lists GTI campaigns or reports related to an IOC, a threat actor or malware family, or another collection.",
        category="threat_intelligence",
        mcp_tool_name="list_related_threat_collections",
        composed=False,
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/threat_intel/related",
    )
    def list_related_threat_collections(self, collection_type: str = "CAMPAIGN", ioc: Optional[str] = None,
                                        association: Optional[str] = None, collection: Optional[str] = None,
                                        max_results: int = 40) -> ThreatCollectionBatch:
        """Related campaigns or reports; give exactly one of ``ioc``, ``association``, ``collection``."""
        return self._threat_intel_wf.related(collection_type=collection_type, ioc=ioc, association=association,
                                             collection=collection, max_results=max_results)
