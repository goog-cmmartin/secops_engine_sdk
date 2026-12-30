#!/usr/bin/env python3
"""Declarative Google ADK 2 Agent Code Generator.

Reads agent manifest YAMLs from agents/manifests/, validates declared capabilities against
the SecOps Workflow Registry, and emits typed Google ADK 2 agent classes into agents/generated/.
"""

import argparse
from pathlib import Path
import sys
from typing import Any, Dict, List
import yaml

# Add project root to sys.path
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from secops_engine_sdk.engine.facade import SecOpsEngine
from secops_engine_sdk.engine.registry import WorkflowRegistry
from secops_engine_sdk.engine.taxonomy import has_tenant_side_effects


class _InertAdapterForValidation:
    """Inert adapter used solely to construct registry during offline validation."""

    def __getattr__(self, name: str) -> Any:
        def _no_op(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError(f"Offline validation: {name} must not be called")
        return _no_op


def load_manifests(manifests_dir: Path) -> List[Dict[str, Any]]:
    """Loads all YAML agent manifests from the specified directory."""
    manifests = []
    for file_path in sorted(manifests_dir.glob("*.yaml")):
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
                if not data or not isinstance(data, dict):
                    continue
                data["_source_file"] = str(file_path)
                manifests.append(data)
        except Exception as e:
            print(f"Error loading manifest {file_path}: {e}", file=sys.stderr)
            sys.exit(1)
    return manifests


def validate_manifests(manifests: List[Dict[str, Any]], registry: WorkflowRegistry) -> None:
    """Validates that all capabilities declared in manifests exist in the WorkflowRegistry
    and do not expose direct tenant-mutating side effects to autonomous agents.
    """
    errors = []
    caps_by_id = {c.capability_id: c for c in registry.list_capabilities()}

    for m in manifests:
        key = m.get("key")
        name = m.get("name")
        caps = m.get("capabilities", [])

        if not key or not name:
            errors.append(f"Manifest {m.get('_source_file')} missing required 'key' or 'name'.")

        for cap_id in caps:
            cap = caps_by_id.get(cap_id)
            if cap is None:
                errors.append(
                    f"Agent '{key}' requests unknown capability '{cap_id}'. "
                    f"Must be one of the registered engine capabilities."
                )
            elif has_tenant_side_effects(cap):
                errors.append(
                    f"Agent '{key}' requests tenant-mutating capability '{cap_id}' "
                    f"(side_effects={cap.side_effects}). Agents must submit proposals instead."
                )

    if errors:
        print("Manifest validation failed with errors:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        sys.exit(1)


def generate_agent_module(manifest: Dict[str, Any]) -> str:
    """Generates Python source code for an agent class."""
    key = manifest["key"]
    class_name = "".join(part.capitalize() for part in key.split("_")) + "Agent"
    caps = manifest.get("capabilities", [])
    caps_repr = repr(caps)

    custom_binds = ""
    # Imports needed by the generated __init__ wiring itself (not by tool methods).
    custom_imports = ""

    if key == "yaral_optimizer":
        custom_binds = "        self._tools[\"submit_rule_proposal\"] = self.submit_rule_proposal\n"

    elif key == "secops_dispatcher":
        custom_binds = (
            "        self._tools[\"list_fleet_agents\"] = self.list_fleet_agents\n"
            "        self._tools[\"delegate_task\"] = self.delegate_task\n"
            "        self._tools[\"list_open_proposals\"] = self.list_open_proposals\n"
            "        self._tools[\"audit_parsers\"] = self.audit_parsers\n"
            "        self._tools[\"audit_feeds\"] = self.audit_feeds\n"
            "        self._tools[\"diagnose_unparsed_logs\"] = self.diagnose_unparsed_logs\n"
        )

    elif key == "logjammer_agent":
        custom_binds = (
            "        self._tools[\"list_available_log_types\"] = self.list_available_log_types\n"
            "        self._tools[\"generate_scenario_logs\"] = self.generate_scenario_logs\n"
            "        self._tools[\"learn_log_schema\"] = self.learn_log_schema\n"
        )

    elif key == "identity_governor":
        custom_binds = (
            "        self._tools[\"audit_chronicle_iam_bindings\"] = self.audit_chronicle_iam_bindings\n"
            "        self._tools[\"query_chronicle_custom_roles\"] = self.query_chronicle_custom_roles\n"
            "        self._tools[\"query_inventory_identity_report\"] = self.query_inventory_identity_report\n"
            "        self._tools[\"run_identity_drift_audit\"] = self.run_identity_drift_audit\n"
        )

    elif key == "detection_decay_agent":
        custom_binds = (
            "        self._tools[\"run_decay_synchronization\"] = self.run_decay_synchronization\n"
            "        self._tools[\"audit_single_rule_decay\"] = self.audit_single_rule_decay\n"
            "        self._tools[\"check_udm_field_population\"] = self.check_udm_field_population\n"
            "        self._tools[\"submit_decay_proposal\"] = self.submit_decay_proposal\n"
            "        self._tools[\"list_decay_queue\"] = self.list_decay_queue\n"
        )

    elif key == "detection_tuning_agent":
        custom_binds = (
            "        self._tools[\"find_noisy_rules\"] = self.find_noisy_rules\n"
            "        self._tools[\"get_field_value_distribution\"] = self.get_field_value_distribution\n"
            "        self._tools[\"get_detection_event_samples\"] = self.get_detection_event_samples\n"
            "        self._tools[\"synthesize_tuning_proposal\"] = self.synthesize_tuning_proposal\n"
            "        self._tools[\"submit_tuning_proposal\"] = self.submit_tuning_proposal\n"
        )

    elif key == "feed_health_agent":
        custom_binds = (
            "        self._tools[\"audit_feeds\"] = self.audit_feeds\n"
            "        self._tools[\"get_feed_details\"] = self.get_feed_details\n"
            "        self._tools[\"check_feed_latency\"] = self.check_feed_latency\n"
            "        self._tools[\"submit_feed_proposal\"] = self.submit_feed_proposal\n"
        )

    elif key == "parser_health_agent":
        custom_binds = (
            "        self._tools[\"audit_parsers\"] = self.audit_parsers\n"
            "        self._tools[\"get_parser_cbn\"] = self.get_parser_cbn\n"
            "        self._tools[\"get_parser_extension\"] = self.get_parser_extension\n"
            "        self._tools[\"diagnose_unparsed_logs\"] = self.diagnose_unparsed_logs\n"
            "        self._tools[\"run_parser_test\"] = self.run_parser_test\n"
            "        self._tools[\"submit_parser_proposal\"] = self.submit_parser_proposal\n"
        )

    elif key == "sql_analyst":
        custom_imports = "from typing import Dict\nfrom secops_engine_sdk.engine.schema_catalog import SecOpsSchemaCatalog\n"
        custom_binds = """        self.catalog = SecOpsSchemaCatalog()
        self.system_instruction = self.catalog.get_nl_to_sql_system_prompt()
        self.last_widget: Optional[Dict[str, Any]] = None
        # Replace raw dashboard tools with canonical GoogleSQL handlers with widget capture
        self._tools.pop("validate_dashboard_query", None)
        self._tools.pop("execute_dashboard_query", None)
        self._tools["validate_sql"] = self.validate_sql
        self._tools["execute_sql"] = self.execute_sql
        self._tools["get_table_schema"] = self.get_table_schema
        self._tools["explain_query"] = self.explain_query
"""

    elif key == "gcp_telemetry":
        custom_binds = (
            "        self._tools[\"audit_chronicle_telemetry\"] = self.audit_chronicle_telemetry\n"
            "        self._tools[\"query_metrics\"] = self.query_metrics\n"
            "        self._tools[\"search_audit_logs\"] = self.search_audit_logs\n"
        )

    elif key == "tenant_posture":
        custom_binds = (
            "        self._tools[\"audit_tenant_posture\"] = self.audit_tenant_posture\n"
            "        self._tools[\"snapshot_tenant_baseline\"] = self.snapshot_tenant_baseline\n"
            "        self._tools[\"detect_configuration_drift\"] = self.detect_configuration_drift\n"
            "        self._tools[\"query_settings_slice\"] = self.query_settings_slice\n"
            "        self._tools[\"list_historical_baselines\"] = self.list_historical_baselines\n"
        )

    elif key == "playbook_decay":
        custom_binds = (
            "        self._tools[\"audit_playbook_decay\"] = self.audit_playbook_decay\n"
            "        self._tools[\"get_playbook_decay_report\"] = self.get_playbook_decay_report\n"
            "        self._tools[\"list_playbook_reports\"] = self.list_playbook_reports\n"
        )
    elif key in ("timestamp_integrity", "timestamp_integrity_agent"):
        custom_binds = (
            "        self._tools[\"audit_timestamp_integrity\"] = self.audit_timestamp_integrity\n"
            "        self._tools[\"get_timestamp_integrity_report\"] = self.get_timestamp_integrity_report\n"
            "        self._tools[\"list_timestamp_integrity_history\"] = self.list_timestamp_integrity_history\n"
        )

    elif key in ("rule_conflict", "rule_conflict_agent"):
        custom_binds = (
            "        self._tools[\"audit_rule_conflicts\"] = self.audit_rule_conflicts\n"
            "        self._tools[\"batch_audit_rule_conflicts\"] = self.batch_audit_rule_conflicts\n"
            "        self._tools[\"find_similar_rules\"] = self.find_similar_rules\n"
            "        self._tools[\"sync_rule_embeddings\"] = self.sync_rule_embeddings\n"
            "        self._tools[\"get_stored_rule_conflict\"] = self.get_stored_rule_conflict\n"
            "        self._tools[\"list_stored_rule_conflicts\"] = self.list_stored_rule_conflicts\n"
        )
    elif key == "mitre_attack_agent":
        custom_binds = """        self._tools["audit_mitre_coverage"] = self.audit_mitre_coverage
        self._tools["sync_rules_cache"] = self.sync_rules_cache
        self._tools["get_latest_assessment"] = self.get_latest_assessment
"""

    # Agent-specific tool methods live in real modules (agents/tools/<key>.py);
    # the generated agent subclasses that class and only adds manifest wiring.
    tools_module = REPO_ROOT / "secops_engine_sdk" / "agents" / "tools" / f"{key}.py"
    if tools_module.exists():
        base_class = class_name[: -len("Agent")] + "Tools"
        base_import = f"from secops_engine_sdk.agents.tools.{key} import {base_class}"
    else:
        base_class = "BaseSecOpsAdkAgent"
        base_import = "from secops_engine_sdk.agents.core.base_adk_agent import BaseSecOpsAdkAgent"

    return f'''"""Generated Google ADK 2 Agent: {manifest["name"]}.

Auto-generated from agents/manifests/{key}.yaml. Do not edit directly.
"""

from typing import Any, Optional
{custom_imports}{base_import}
from secops_engine_sdk.engine.facade import SecOpsEngine
from secops_engine_sdk.agents.core.proposal_manager import ProposalManager
from secops_engine_sdk.agents.core.evidence_store import EvidenceFabricStore


class {class_name}({base_class}):
    """{manifest.get("role", manifest["name"])}.

    {manifest.get("description", "").strip()}
    """

    CAPABILITIES = {caps_repr}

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
            name={manifest["name"]!r},
            handle={manifest["handle"]!r},
            role={manifest.get("role", manifest["name"])!r},
            subsystem={manifest.get("subsystem", "general")!r},
            description={manifest.get("description", "").strip()!r},
            system_instruction={manifest.get("system_instruction", "").strip()!r},
            model={manifest.get("model", "gemini-3.8-flash")!r},
            default_stream={manifest.get("default_stream", "general")!r},
            default_topic={manifest.get("default_topic", "inbox")!r},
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

{custom_binds}'''


def generate_init_module(manifests: List[Dict[str, Any]]) -> str:
    """Generates __init__.py exporting all agent classes and a fleet factory."""
    imports = []
    classes = []
    fleet_entries = []

    for m in manifests:
        key = m["key"]
        class_name = "".join(part.capitalize() for part in key.split("_")) + "Agent"
        imports.append(f"from secops_engine_sdk.agents.generated.{key} import {class_name}")
        classes.append(class_name)
        fleet_entries.append(f'        "{m["handle"]}": {class_name}(engine=engine, proposal_manager=proposal_manager, inventory_client=inventory_client, evidence_store=evidence_store, work_queue=work_queue, lifecycle_manager=lifecycle_manager),')

    imports_code = "\n".join(imports)
    fleet_code = "\n".join(fleet_entries)
    all_exports = ", ".join(f'"{c}"' for c in classes)

    return f'''"""Generated Google SecOps Agent Fleet.

Auto-generated by scripts/generate_adk_agents.py.
"""

from typing import Any, Dict, Optional
from secops_engine_sdk.engine.facade import SecOpsEngine
from secops_engine_sdk.agents.core.proposal_manager import ProposalManager
from secops_engine_sdk.agents.core.base_adk_agent import BaseSecOpsAdkAgent
from secops_engine_sdk.agents.core.evidence_store import EvidenceFabricStore

{imports_code}

__all__ = [{all_exports}, "create_agent_fleet"]


def create_agent_fleet(
    engine: Optional[SecOpsEngine] = None,
    proposal_manager: Optional[ProposalManager] = None,
    inventory_client: Any = None,
    evidence_store: Optional[EvidenceFabricStore] = None,
    work_queue: Optional[Any] = None,
    lifecycle_manager: Optional[Any] = None,
) -> Dict[str, BaseSecOpsAdkAgent]:
    """Instantiates the complete registered fleet of SecOps ADK 2 agents."""
    fleet: Dict[str, BaseSecOpsAdkAgent] = {{
{fleet_code}
    }}
    dispatcher = fleet.get("@secops-dispatcher")
    if dispatcher and hasattr(dispatcher, "set_fleet"):
        dispatcher.set_fleet(fleet)
    return fleet
'''


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate Google ADK 2 agents from YAML manifests.")
    parser.add_argument("--check", action="store_true", help="Check if generated code is up-to-date without writing.")
    args = parser.parse_args()

    manifests_dir = REPO_ROOT / "secops_engine_sdk" / "agents" / "manifests"
    generated_dir = REPO_ROOT / "secops_engine_sdk" / "agents" / "generated"
    generated_dir.mkdir(parents=True, exist_ok=True)

    # 1. Initialize engine registry for validation
    engine = SecOpsEngine(adapter=_InertAdapterForValidation(), custom_registry=WorkflowRegistry())
    manifests = load_manifests(manifests_dir)
    validate_manifests(manifests, engine.registry)

    # 2. Prepare target files and contents
    target_files: Dict[Path, str] = {}
    for m in manifests:
        key = m["key"]
        file_path = generated_dir / f"{key}.py"
        target_files[file_path] = generate_agent_module(m)

    init_path = generated_dir / "__init__.py"
    target_files[init_path] = generate_init_module(manifests)

    # 3. Check or write
    if args.check:
        stale = []
        for path, expected_content in target_files.items():
            if not path.is_file() or path.read_text(encoding="utf-8") != expected_content:
                stale.append(path.name)
        if stale:
            print(f"Stale generated agent files: {', '.join(stale)}. Run scripts/generate_adk_agents.py to update.", file=sys.stderr)
            sys.exit(1)
        print("Generated agent files are up to date.")
        sys.exit(0)

    for path, content in target_files.items():
        path.write_text(content, encoding="utf-8")
        print(f"Generated {path.relative_to(REPO_ROOT)}")

    print(f"Successfully generated {len(manifests)} ADK 2 agents in {generated_dir.relative_to(REPO_ROOT)}.")


if __name__ == "__main__":
    main()
