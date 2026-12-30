"""Tools for the Identity Governor agent.

Subclassed by the generated agent (agents/generated/identity_governor.py), which registers
these methods as tools. Edit tool behaviour here; the generator only writes wiring.
"""

from typing import Any, Dict, Optional
from datetime import datetime, timezone
from secops_engine_sdk.agents.core.evidence_store import diff_iam_audits
from secops_engine_sdk.agents.core.base_adk_agent import BaseSecOpsAdkAgent


class IdentityGovernorTools(BaseSecOpsAdkAgent):
    """Agent-specific tools for Identity Governor."""

    def audit_chronicle_iam_bindings(
        self,
        project_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Audits project GCP IAM policy for default predefined Chronicle roles and assigned members.

        Args:
            project_id: Optional GCP project ID to inspect (defaults to engine project).
        """
        bindings = self.engine.get_chronicle_iam_bindings(project_id=project_id)
        
        # Categorize members across all bindings
        by_role = {}
        users = set()
        groups = set()
        service_accounts = set()
        workforce_pools = set()

        for b in bindings:
            by_role[b.role] = {
                "role_title": b.role_title,
                "is_custom": b.is_custom,
                "members": b.members,
            }
            for m in b.members:
                if m.startswith("user:"):
                    users.add(m[5:])
                elif m.startswith("group:"):
                    groups.add(m[6:])
                elif m.startswith("serviceAccount:"):
                    service_accounts.add(m[15:])
                elif m.startswith("principalSet://") or m.startswith("principal://"):
                    workforce_pools.add(m)

        self.executed_tool_calls.append({
            "agent": self.handle,
            "tool": "audit_chronicle_iam_bindings",
            "capability_id": "identity.iam.bindings",
            "arguments": {"project_id": project_id},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

        return {
            "status": "SUCCESS",
            "project_id": project_id or getattr(self.engine.adapter, "project_id", None),
            "total_chronicle_roles_assigned": len(bindings),
            "users_count": len(users),
            "users": sorted(list(users)),
            "groups_count": len(groups),
            "groups": sorted(list(groups)),
            "service_accounts_count": len(service_accounts),
            "service_accounts": sorted(list(service_accounts)),
            "workforce_pools_count": len(workforce_pools),
            "workforce_pools": sorted(list(workforce_pools)),
            "roles": by_role,
        }

    def query_chronicle_custom_roles(
        self,
        project_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Discovers custom GCP IAM roles within the project granting chronicle.* permissions.

        Args:
            project_id: Optional GCP project ID to inspect.
        """
        custom_roles = self.engine.get_chronicle_custom_roles(project_id=project_id)
        
        roles_summary = []
        for r in custom_roles:
            roles_summary.append({
                "role_name": r.role_name,
                "title": r.title,
                "description": r.description,
                "stage": r.stage,
                "chronicle_permissions_count": len(r.chronicle_permissions),
                "chronicle_permissions": r.chronicle_permissions,
                "total_permissions_count": r.total_permissions_count,
            })

        self.executed_tool_calls.append({
            "agent": self.handle,
            "tool": "query_chronicle_custom_roles",
            "capability_id": "identity.custom_roles.list",
            "arguments": {"project_id": project_id},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

        return {
            "status": "SUCCESS",
            "project_id": project_id or getattr(self.engine.adapter, "project_id", None),
            "custom_roles_count": len(custom_roles),
            "custom_roles": roles_summary,
        }

    def query_inventory_identity_report(
        self,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Queries the configured SecOps Inventory service for SecOps Access and Identity reports.

        Args:
            tenant_id: Target tenant identifier or project ID.
        """
        report = self.engine.fetch_inventory_identity_report(
            tenant_id=tenant_id,
        )

        self.executed_tool_calls.append({
            "agent": self.handle,
            "tool": "query_inventory_identity_report",
            "capability_id": "identity.inventory.report",
            "arguments": {"tenant_id": tenant_id},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

        return report

    def run_identity_drift_audit(
        self,
        project_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Runs a complete IAM audit snapshot, stores it in the Evidence Fabric, and computes privilege drift against prior runs.

        Args:
            project_id: Target GCP project ID.
        """
        proj = project_id or getattr(self.engine.adapter, "project_id", None)
        rep = self.engine.generate_identity_governance_report(
            project_id=proj,
        )

        # Retrieve prior audit from Evidence Fabric
        prior_audit = None
        if self.evidence_store:
            prior_audit = self.evidence_store.get_latest_iam_audit(project_id=proj)

        curr_payload = {
            "audit_id": f"iam_audit_{proj}_{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}",
            "project_id": proj,
            "timestamp": rep.timestamp,
            "chronicle_bindings": [
                {
                    "role": b.role,
                    "role_title": b.role_title,
                    "is_custom": b.is_custom,
                    "members": b.members,
                }
                for b in rep.chronicle_bindings
            ],
            "custom_roles": [
                {
                    "role_name": r.role_name,
                    "title": r.title,
                    "chronicle_permissions": r.chronicle_permissions,
                }
                for r in rep.custom_roles
            ],
            "total_privileged_users": rep.total_privileged_users,
            "total_groups": rep.total_groups,
            "total_service_accounts": rep.total_service_accounts,
            "total_workforce_pools": rep.total_workforce_pools,
            "inventory_summary": rep.inventory_summary,
        }

        # Save to Evidence Fabric
        audit_id = curr_payload["audit_id"]
        if self.evidence_store:
            audit_id = self.evidence_store.save_iam_audit(curr_payload)

        # Compute privilege drift
        drift_result = diff_iam_audits(prior_audit, curr_payload)

        # Attach interactive UI widget
        identity_widget = {
            "type": "identity_governance_card",
            "audit_id": audit_id,
            "project_id": proj,
            "has_drift": drift_result.get("has_drift", False),
            "drift_status": drift_result.get("status"),
            "drift_summary": drift_result.get("summary"),
            "members_added": drift_result.get("members_added", []),
            "members_removed": drift_result.get("members_removed", []),
            "custom_roles_count": len(rep.custom_roles),
            "users_count": rep.total_privileged_users,
            "groups_count": rep.total_groups,
            "service_accounts_count": rep.total_service_accounts,
            "workforce_pools_count": rep.total_workforce_pools,
            "timestamp": rep.timestamp,
        }
        self.last_widget = identity_widget

        self.executed_tool_calls.append({
            "agent": self.handle,
            "tool": "run_identity_drift_audit",
            "capability_id": "identity.audit.drift",
            "arguments": {"project_id": proj},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

        return {
            "status": "SUCCESS",
            "audit_id": audit_id,
            "project_id": proj,
            "timestamp": rep.timestamp,
            "drift": drift_result,
            "total_users": rep.total_privileged_users,
            "total_groups": rep.total_groups,
            "total_service_accounts": rep.total_service_accounts,
            "total_workforce_pools": rep.total_workforce_pools,
            "custom_roles_count": len(rep.custom_roles),
            "widget": identity_widget,
        }
