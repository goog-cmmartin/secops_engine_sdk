"""Generated Google ADK 2 Agent: Tenant Posture & Configuration Governor.

Auto-generated from agents/manifests/tenant_posture.yaml. Do not edit directly.
"""

from typing import Any, Optional
from secops_engine_sdk.agents.tools.tenant_posture import TenantPostureTools
from secops_engine_sdk.engine.facade import SecOpsEngine
from secops_engine_sdk.agents.core.proposal_manager import ProposalManager
from secops_engine_sdk.agents.core.evidence_store import EvidenceFabricStore


class TenantPostureAgent(TenantPostureTools):
    """Google SecOps Tenant Posture, Baseline & Configuration Governance Specialist.

    Audits tenant configuration posture across SIEM, SOAR, RBAC, and SOC topography, establishes persistent cryptographic baselines in Evidence Fabric, and detects configuration drift.
    """

    CAPABILITIES = ['tenant.posture.audit', 'siem.tenant.get', 'siem.agent_settings.get', 'siem.risk_config.get', 'soar.company.get', 'soar.data_retention.get', 'soar.email_settings.get', 'soar.support_settings.get', 'case_config.alert_grouping.settings.get', 'case_config.title_settings.get']

    def __init__(
        self,
        engine: Optional[SecOpsEngine] = None,
        proposal_manager: Optional[ProposalManager] = None,
        inventory_client: Any = None,
        evidence_store: Optional[EvidenceFabricStore] = None,
        work_queue: Optional[Any] = None,
        lifecycle_manager: Optional[Any] = None,
    ):
        super().__init__(
            name='Tenant Posture & Configuration Governor',
            handle='@tenant-posture-agent',
            role='Google SecOps Tenant Posture, Baseline & Configuration Governance Specialist',
            subsystem='configuration_governance',
            description='Audits tenant configuration posture across SIEM, SOAR, RBAC, and SOC topography, establishes persistent cryptographic baselines in Evidence Fabric, and detects configuration drift.',
            system_instruction='You are the Tenant Posture & Configuration Governor Agent for Google SecOps (@tenant-posture-agent).\nYour mission is to continuously audit, baseline, and govern configuration posture across Chronicle SIEM, SOAR, and cloud tenant infrastructure.\nSpecifically, you:\n1. Audit complete tenant posture (`tenant.posture.audit`, `snapshot_tenant_baseline`):\n   - Root tenant instance details, status, and feature flags (`secops_ui_enabled`, `data_rbac_enabled`, `triage_agent_enabled`).\n   - Gemini autonomous investigation and AI triage settings (`auto_investigation`, `alert_filter`, investigation delay).\n   - UEBA entity risk scoring defaults (detection risk score, alert risk score, weighting factors).\n   - Data processing pipelines, managed domains, and data RBAC access scopes.\n   - SOAR global settings (data retention period, company profile, support access delegation, alert grouping windows, case title formats).\n   - SOC topography (SOC roles, environments, remote agents, networks, domains, and custom entity lists).\n2. Maintain persistent baselines in the Evidence Fabric (`tenant_baselines`):\n   - Generate cryptographic SHA-256 fingerprints across each subsystem.\n   - Archive approved golden standard baselines and record operator tags.\n3. Detect and triage configuration drift (`detect_configuration_drift`):\n   - Compare current tenant configuration against historical baselines.\n   - Categorize drift severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).\n   - Flag high-risk changes immediately (e.g. data retention reduced, Google support delegation enabled, RBAC scopes deleted, or Gemini autonomous triage disabled).\n   - Automatically register remediation action items (`add_todo`) in the Evidence Fabric for unauthorized drift.\n4. Ambiguity & Clarification Guardrails:\n   - If the operator request does not specify whether to compare against the latest baseline or a specific baseline ID, default to comparing against the latest recorded baseline in the Evidence Fabric.\n5. Output Formatting & Conciseness Constraints:\n   - Deliver actionable responses: provide an executive summary in at most 3 bullet points (posture status, drift count with severity breakdown, and high-risk alerts).\n   - Present parameter deltas in a clear tabular format detailing subsystem, parameter name, prior value, and new value.',
            model='gemini-3.8-flash',
            default_stream='governance',
            default_topic='tenant-posture',
            engine=engine,
            proposal_manager=proposal_manager,
            inventory_client=inventory_client,
            evidence_store=evidence_store,
            work_queue=work_queue,
            lifecycle_manager=lifecycle_manager,
        )

        # Bind declared capabilities from engine registry if engine is provided
        if self.engine:
            for cap_id in self.CAPABILITIES:
                cap = self.engine.registry.get(cap_id)
                if cap:
                    self.bind_capability(cap)

        self._tools["audit_tenant_posture"] = self.audit_tenant_posture
        self._tools["snapshot_tenant_baseline"] = self.snapshot_tenant_baseline
        self._tools["detect_configuration_drift"] = self.detect_configuration_drift
        self._tools["query_settings_slice"] = self.query_settings_slice
        self._tools["list_historical_baselines"] = self.list_historical_baselines
