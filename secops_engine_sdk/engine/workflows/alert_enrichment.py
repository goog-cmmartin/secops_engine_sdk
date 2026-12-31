"""Alert enrichment: the enrichment-action catalog for a SIEM alert, and running actions on it.

Endpoints verified live 2026-12-31 on a demo tenant: ``enrichmentAgent:fetchActions``
(catalog), ``enrichmentAgent:fetchAlertData`` (alert entities) and
``enrichmentAgent:executeActions`` (synchronous run). The platform returns only actions
categorised as enrichment and configured for the alert's environment, faults actions whose
target entity is not in the alert, and cuts ``resultJson`` at 100,000 characters.
"""

import json
from typing import Any, Dict, List, Optional, Tuple

from secops_engine_sdk.engine.domain import (
    EnrichmentAction,
    EnrichmentActionParameter,
    EnrichmentActionResult,
    EnrichmentCatalog,
    EnrichmentRunResult,
)
from secops_engine_sdk.engine.workflows.tina_investigation import resolve_siem_alert_id


def parse_enrichment_catalog(alert_id: str, raw: Dict[str, Any]) -> EnrichmentCatalog:
    actions: List[EnrichmentAction] = []
    for integ in raw.get("integrations") or []:
        for a in integ.get("actions") or []:
            params = [
                EnrichmentActionParameter(
                    name=p.get("name", ""), type=p.get("type"), description=p.get("description"),
                    mandatory=bool(p.get("mandatory")), default_value=p.get("defaultValue"),
                    optional_values=p.get("optionalValuesJson"),
                )
                for p in a.get("parameters") or []
            ]
            actions.append(EnrichmentAction(
                integration=integ.get("integration", ""), integration_instance=integ.get("integrationInstance", ""),
                integration_display_name=integ.get("displayName"), display_name=a.get("displayName", ""),
                short_description=a.get("shortDescription"), description=a.get("description"),
                entity_types=list(a["entityTypes"]) if a.get("entityTypes") else None, parameters=params,
            ))
    return EnrichmentCatalog(alert_id=alert_id, actions=actions)


def _param_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _parse_result(raw: Dict[str, Any]) -> EnrichmentActionResult:
    integration = raw.get("integration", "")
    name = raw.get("displayName", "")
    prefix = f"{integration}_"
    if integration and name.startswith(prefix):
        name = name[len(prefix):]  # COMPLETED results report "<Integration>_<Action>"
    text = raw.get("resultJson")
    parsed: Optional[Any] = None
    truncated = False
    if text:
        try:
            parsed = json.loads(text)
        except ValueError:
            truncated = len(text) >= 100000
    delta: Optional[Any] = raw.get("resultEntitiesDelta")
    if isinstance(delta, str):
        try:
            delta = json.loads(delta)
        except ValueError:
            pass
    return EnrichmentActionResult(
        integration=integration, action=name, status=raw.get("status"), entity_id=raw.get("entityId") or None,
        message=raw.get("message"), result_value=raw.get("resultValue"), result_json=parsed, result_json_raw=text,
        result_json_truncated=truncated, entities_delta=delta, action_result_id=raw.get("actionResultId"),
        execution_time_seconds=raw.get("executionTimeSeconds"),
    )


class ListEnrichmentActionsWorkflow:
    """Returns the enrichment-action catalog for a SIEM alert."""

    def __init__(self, adapter: Any):
        self.adapter = adapter

    def execute(self, alert: Any) -> EnrichmentCatalog:
        alert_id = resolve_siem_alert_id(alert)
        return parse_enrichment_catalog(alert_id, self.adapter.fetch_enrichment_actions(alert_id))


class RunEnrichmentActionsWorkflow:
    """Checks requested actions against the alert's catalog and entities, then runs them."""

    def __init__(self, adapter: Any):
        self.adapter = adapter

    def execute(self, alert: Any, actions: List[Dict[str, Any]], confirm: bool = False) -> EnrichmentRunResult:
        alert_id = resolve_siem_alert_id(alert)
        if not actions:
            raise ValueError("actions must list at least one action.")
        if not confirm:
            raise ValueError("Running enrichment actions calls integrations and can update SOAR entities; "
                             "pass confirm=True.")
        catalog = parse_enrichment_catalog(alert_id, self.adapter.fetch_enrichment_actions(alert_id))
        entities: Optional[Dict[str, Tuple[str, str]]] = None
        requests: List[Dict[str, Any]] = []
        for i, spec in enumerate(actions):
            integration = str(spec.get("integration") or "").strip()
            name = str(spec.get("action") or spec.get("display_name") or "").strip()
            if not integration or not name:
                raise ValueError(f"actions[{i}] needs 'integration' and 'action'.")
            found = catalog.find(integration, name)
            if found is None:
                available = ", ".join(f"{a.integration}/{a.display_name}" for a in catalog.actions) or "none"
                raise ValueError(f"actions[{i}]: {integration}/{name} is not an enrichment action configured "
                                 f"for {alert_id}. Available: {available}.")
            targets = [str(t).strip() for t in spec.get("entities") or [] if str(t).strip()]
            if found.entity_types is None and targets:
                raise ValueError(f"actions[{i}]: {found.display_name} takes no target entities.")
            if found.entity_types is not None:
                if not targets:
                    raise ValueError(f"actions[{i}]: {found.display_name} needs target entities of type "
                                     f"{', '.join(found.entity_types)}.")
                if entities is None:
                    data = self.adapter.fetch_enrichment_alert_data(alert_id)
                    entities = {str(x.get("entityId", "")).lower(): (str(x.get("entityId", "")), str(x.get("entityType", "")))
                                for x in data.get("entities") or []}
                allowed = {t.upper() for t in found.entity_types}
                canonical: List[str] = []
                for t in targets:
                    match = entities.get(t.lower())
                    if match is None:
                        raise ValueError(f"actions[{i}]: entity {t!r} is not in alert {alert_id}. "
                                         f"Alert entities: {', '.join(sorted(v[0] for v in entities.values())) or 'none'}.")
                    entity_id, etype = match
                    if etype.upper() not in allowed:
                        raise ValueError(f"actions[{i}]: entity {t!r} is {etype}; {found.display_name} "
                                         f"supports {', '.join(found.entity_types)}.")
                    # The platform matches identifiers case-sensitively (verified live): send the alert's own form.
                    canonical.append(entity_id)
                targets = canonical
            given = {str(k): _param_value(v) for k, v in (spec.get("parameters") or {}).items()}
            known = {p.name for p in found.parameters}
            unknown = sorted(set(given) - known)
            if unknown:
                raise ValueError(f"actions[{i}]: unknown parameters {unknown} for {found.display_name}; "
                                 f"known: {sorted(known)}.")
            missing = [p.name for p in found.parameters
                       if p.mandatory and p.name not in given and p.default_value in (None, "")]
            if missing:
                raise ValueError(f"actions[{i}]: missing mandatory parameters {missing} for {found.display_name}.")
            requests.append({"integration": found.integration, "displayName": found.display_name,
                             "integrationInstance": found.integration_instance, "targetEntities": targets,
                             "parameters": given})
        raw = self.adapter.execute_enrichment_actions(alert_id, requests)
        result = EnrichmentRunResult(alert_id=alert_id, execution_time_seconds=raw.get("executionTimeSeconds"),
                                     results=[_parse_result(r) for r in raw.get("results") or []])
        for r in result.faulted:
            result.warnings.append(f"{r.integration}/{r.action} ended {r.status}: {r.message}")
        for r in result.results:
            if r.result_json_truncated:
                result.warnings.append(f"{r.integration}/{r.action} result JSON was cut at 100,000 characters "
                                       "by the platform; raw text kept in result_json_raw.")
        if len(result.results) != len(requests):
            result.warnings.append(f"Sent {len(requests)} actions but got {len(result.results)} results.")
        return result
