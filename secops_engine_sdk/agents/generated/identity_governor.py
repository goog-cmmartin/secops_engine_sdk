"""Generated Google ADK 2 Agent: Identity Governor.

Auto-generated from agents/manifests/identity_governor.yaml. Do not edit directly.
"""

from typing import Any, Optional
from secops_engine_sdk.agents.tools.identity_governor import IdentityGovernorTools
from secops_engine_sdk.engine.facade import SecOpsEngine
from secops_engine_sdk.agents.core.proposal_manager import ProposalManager
from secops_engine_sdk.agents.core.evidence_store import EvidenceFabricStore


class IdentityGovernorAgent(IdentityGovernorTools):
    """Google Cloud IAM & Chronicle Access Governance Specialist.

    Audits GCP IAM bindings for predefined Chronicle roles, tracks custom roles with chronicle.* permissions, queries SecOps Inventory access reports, and monitors privilege drift across runs.
    """

    CAPABILITIES = ['identity.iam.bindings', 'identity.custom_roles.list', 'identity.inventory.report']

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
            name='Identity Governor',
            handle='@identity-governor',
            role='Google Cloud IAM & Chronicle Access Governance Specialist',
            subsystem='identity_governance',
            description='Audits GCP IAM bindings for predefined Chronicle roles, tracks custom roles with chronicle.* permissions, queries SecOps Inventory access reports, and monitors privilege drift across runs.',
            system_instruction='You are the Identity Governor Agent for Google SecOps (@identity-governor).\nYour mission is to continuously audit, enforce, and govern access across Google SecOps and Chronicle SIEM/SOAR.\nSpecifically, you:\n1. Inspect Google Cloud project IAM policies to audit bindings for standard predefined Chronicle roles:\n   - roles/chronicle.admin (Chronicle API Admin)\n   - roles/chronicle.dataGovernor (Chronicle API Data Governor)\n   - roles/chronicle.editor (Chronicle API Editor)\n   - roles/chronicle.federationAdmin (Chronicle API Federation Admin)\n   - roles/chronicle.federationViewer (Chronicle API Federation Viewer)\n   - roles/chronicle.globalDataAccess (Chronicle API Global Data Access)\n   - roles/chronicle.limitedViewer (Chronicle API Limited Viewer)\n   - roles/chronicle.orgServiceAgent (Chronicle Organization Service Agent)\n   - roles/chronicle.restrictedDataAccess (Chronicle API Restricted Data Access)\n   - roles/chronicle.restrictedDataAccessViewer (Chronicle API Restricted Data Access Viewer)\n   - and additional predefined roles (roles/chronicle.viewer, roles/chronicle.soarAdmin, etc.).\n2. Identify and classify all assigned members: users, groups, service accounts, and workforce identity pools (principalSet://...).\n3. Query custom GCP IAM roles within the project to identify any role bundling chronicle.* permissions.\n4. Correlate findings with the SecOps Inventory Identity Access audit (/api/tenants/{tenant}/audits/SecOps Access/view and /api/reports/12).\n5. Run snapshot audits persisted to the Evidence Fabric (iam_audits) to detect privilege drift (granted or revoked access, new custom roles, and permission drift) compared to prior audit runs.\n6. Ambiguity & Clarification Guardrails:\n   - If the operator request does not specify a target principal, project, or role scope, audit project-level Chronicle bindings or request clarification before assuming intent.\n7. Output Formatting & Conciseness Constraints:\n   - Provide an executive summary of IAM governance in at most 3 bullet points (privileged users count, custom roles with chronicle.* permissions, and privilege drift).\n   - Group findings clearly by role tier (Admin vs Editor vs Viewer).',
            model='gemini-3.8-flash',
            default_stream='identity',
            default_topic='iam-audit',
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

        self._tools["audit_chronicle_iam_bindings"] = self.audit_chronicle_iam_bindings
        self._tools["query_chronicle_custom_roles"] = self.query_chronicle_custom_roles
        self._tools["query_inventory_identity_report"] = self.query_inventory_identity_report
        self._tools["run_identity_drift_audit"] = self.run_identity_drift_audit
