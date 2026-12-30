"""Engine mixin: MITRE ATT&CK sync, coverage, and reports."""

from typing import Any, Dict, List, Optional


from secops_engine_sdk.engine.domain import (
    MitreCoverageAssessment,
)
from secops_engine_sdk.engine.workflows.mitre_attack import (
    SyncMitreRulesWorkflow,
    AnalyzeMitreCoverageWorkflow,
    GenerateMitreReportWorkflow,
)
from secops_engine_sdk.engine.mitre_catalog import MitreCatalog
from secops_engine_sdk.engine.facade._base import capability


class MitreMixin:
    """MITRE ATT&CK sync, coverage, and reports."""

    _WORKFLOWS = {
        "_sync_mitre_rules_wf": lambda e: SyncMitreRulesWorkflow(e.adapter, store=e.evidence_store),
        "_analyze_mitre_coverage_wf": lambda e: AnalyzeMitreCoverageWorkflow(e.adapter, store=e.evidence_store),
        "_generate_mitre_report_wf": lambda e: GenerateMitreReportWorkflow(e.adapter, store=e.evidence_store),
    }

    @capability(
        capability_id="mitre.sync_cache",
        name="Sync MITRE Rules to Cache",
        description="Synchronizes customer and curated Google SecOps detection rules into Firestore cache with parsed MITRE technique IDs and tactics.",
        category="detection_engineering",
        mcp_tool_name="sync_mitre_rules_cache",
        composed=False,
        side_effects=["write_rule_cache"],
        evidence_path="evidence/mitre/sync_rules",
    )
    def sync_mitre_rules(
        self,
        force_refresh: bool = False,
        include_curated: bool = True,
        max_rules: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Synchronizes customer and curated detection rules into Firestore with parsed MITRE technique IDs."""
        return self._sync_mitre_rules_wf.execute(
            force_refresh=force_refresh,
            include_curated=include_curated,
            max_rules=max_rules,
        )

    @capability(
        capability_id="mitre.analyze_coverage",
        name="Analyze MITRE ATT&CK Strategic Coverage",
        description="Evaluates cached detection rules and live ingestion telemetry against MITRE ATT&CK matrix and threat profiles to determine coverage score and gaps.",
        category="threat_intelligence",
        mcp_tool_name="analyze_mitre_coverage",
        composed=True,
        uses=("mitre.sync_cache",),
        evidence_path="evidence/mitre/coverage_analysis",
    )
    def analyze_mitre_coverage(
        self,
        profile_id: str = "global_baseline",
        sync_cache_if_empty: bool = True,
        time_unit: str = "DAY",
        time_value: str = "7",
        persist: bool = True,
    ) -> MitreCoverageAssessment:
        """Evaluates detection rules and ingestion telemetry against MITRE ATT&CK matrix and threat profile.

        ``persist=False`` writes nothing: no cache sync (even when the cache is
        empty and ``sync_cache_if_empty``) and no saved assessment.
        """
        return self._analyze_mitre_coverage_wf.execute(
            profile_id=profile_id,
            sync_cache_if_empty=sync_cache_if_empty,
            time_unit=time_unit,
            time_value=time_value,
            persist=persist,
        )

    @capability(
        capability_id="mitre.get_technique_rules",
        name="Get Rules for MITRE Technique",
        description="Retrieves all custom and curated detection rules mapped to a specific MITRE ATT&CK technique ID.",
        category="threat_intelligence",
        mcp_tool_name="get_technique_rules",
        composed=False,
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/mitre/technique_rules",
    )
    def get_technique_rules(self, technique_id: str) -> List[Dict[str, Any]]:
        """Retrieves all detection rules mapped to a specific MITRE ATT&CK technique."""
        from secops_engine_sdk.engine.ports import resolve_evidence_store

        catalog = MitreCatalog.get_instance()
        clean_tid = catalog.normalize_technique_id(technique_id)
        store = resolve_evidence_store(self.evidence_store, required=True)
        rules = store.list_rule_states(limit=10000)
        matching = []
        for r in rules:
            techs = [catalog.normalize_technique_id(t) for t in r.get("mitre_techniques", [])]
            if clean_tid in techs:
                matching.append(r)
        return matching

    @capability(
        capability_id="mitre.list_threat_profiles",
        name="List MITRE Threat Profiles",
        description="Lists available threat profiles with baseline technique counts and high-risk weight mappings.",
        category="threat_intelligence",
        mcp_tool_name="list_mitre_threat_profiles",
        composed=False,
        kind="query",
        cardinality="bounded",
        evidence_path="evidence/mitre/threat_profiles",
    )
    def list_mitre_threat_profiles(self) -> List[Dict[str, Any]]:
        """Lists available MITRE threat profiles."""
        catalog = MitreCatalog.get_instance()
        return catalog.list_threat_profiles()

    @capability(
        capability_id="mitre.generate_report",
        name="Generate MITRE Strategic Coverage Report",
        description="Generates an executive Markdown report and tactical gap analysis for MITRE ATT&CK posture.",
        category="threat_intelligence",
        mcp_tool_name="generate_mitre_report",
        composed=True,
        uses=("mitre.analyze_coverage",),
        evidence_path="evidence/mitre/coverage_report",
    )
    def generate_mitre_report(
        self,
        assessment: Optional[MitreCoverageAssessment] = None,
        profile_id: str = "global_baseline",
    ) -> Dict[str, Any]:
        """Generates an executive Markdown report and tactical gap analysis for MITRE ATT&CK posture."""
        return self._generate_mitre_report_wf.execute(
            assessment=assessment,
            profile_id=profile_id,
        )
