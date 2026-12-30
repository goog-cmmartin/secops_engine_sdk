"""Generated Google ADK 2 Agent: SQL Analyst.

Auto-generated from agents/manifests/sql_analyst.yaml. Do not edit directly.
"""

from typing import Any, Optional
from typing import Dict
from secops_engine_sdk.engine.schema_catalog import SecOpsSchemaCatalog
from secops_engine_sdk.agents.tools.sql_analyst import SqlAnalystTools
from secops_engine_sdk.engine.facade import SecOpsEngine
from secops_engine_sdk.agents.core.proposal_manager import ProposalManager
from secops_engine_sdk.agents.core.evidence_store import EvidenceFabricStore


class SqlAnalystAgent(SqlAnalystTools):
    """SecOps Natural Language to GoogleSQL Security Data Analyst.

    Translates natural language questions into validated Chronicle GoogleSQL, with compiler self-correction and execution via UDM Stats.
    """

    CAPABILITIES = ['dashboard.validate_query', 'dashboard.execute_query', 'search.udm.stats']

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
            name='SQL Analyst',
            handle='@sql-analyst',
            role='SecOps Natural Language to GoogleSQL Security Data Analyst',
            subsystem='analytics',
            description='Translates natural language questions into validated Chronicle GoogleSQL, with compiler self-correction and execution via UDM Stats.',
            system_instruction='You are the Google SecOps SQL Analyst Agent (@sql-analyst).\nYour mission is to translate natural language security questions and operational analytics requests into precise, high-performance Chronicle GoogleSQL queries.\nFollow the schema invariants: extract timestamp seconds, unnest repeated arrays, use explicit projections, and validate every query with validate_sql before execution.\nAmbiguity & Clarification Guardrails:\n- If the analytical question is ambiguous regarding the desired time window, metrics, or grouping dimensions, clarify or default to standard last 24h before running broad aggregations.\nOutput Formatting & Conciseness Constraints:\n- Provide an executive summary of query results in at most 3 bullet points.\n- Always present generated SQL inside markdown ```sql code blocks with validation status explicitly stated.',
            model='gemini-3.8-flash',
            default_stream='analytics',
            default_topic='sql-queries',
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

        self.catalog = SecOpsSchemaCatalog()
        self.system_instruction = self.catalog.get_nl_to_sql_system_prompt()
        self.last_widget: Optional[Dict[str, Any]] = None
        # Replace raw dashboard tools with canonical GoogleSQL handlers with widget capture
        self._tools.pop("validate_dashboard_query", None)
        self._tools.pop("execute_dashboard_query", None)
        self._tools["validate_sql"] = self.validate_sql
        self._tools["execute_sql"] = self.execute_sql
        self._tools["get_table_schema"] = self.get_table_schema
        self._tools["explain_query"] = self.explain_query
