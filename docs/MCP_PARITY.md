# MCP parity: deliberate exclusions and deferrals

The SDK tracks the official Google SecOps MCP server's tools, but it does not mirror
every one. This page records the tools we chose **not** to add, or to defer, so they
are not re-added by accident. Each entry names the tool, the reason, and what to use
instead.

Before adding a tool listed here, raise it for review first; the reasons below were
checked against a live tenant.

## Not added (deliberate)

| MCP tool(s) | Reason | Use instead |
|---|---|---|
| `create_reference_list`, `get_reference_list`, `update_reference_list` | Reference lists are deprecated, with the functionality due to be sunset in July 2027. | Data Tables (`data_table.*`). |
| `search_entity` | Legacy SOAR ontology lookup (`uniqueEntities`). It returns SOAR's type label and environment for entities seen in cases, but no activity or context, and much of the store is ontology noise. | `entity.search_udm`, `entity.summarize`, `entity.investigate`. The raw call stays available as `SecOpsEngine.search_unique_entities()`. |
| `list_security_alerts`, `get_security_alert`, `update_security_alert` | Legacy SIEM alert-view tools (`legacy:legacyFetchAlertsView`, `legacy:legacyGetAlert`, `legacy:legacyUpdateAlert`). Alert triage runs through SOAR: every SIEM alert is linked to a SOAR case, and closing the case writes status, verdict and comment back to the SIEM alert (observed live: feedback by "Siemplify automation", triage agent verdicts included). The SIEM alert view is a copy of state SOAR owns, and a direct SIEM-side update can disagree with the case. SecOps has no SIEM-only deployments to cover. | Detections and alerts of a rule: `rule.detections.list` (`alert_state="ALERTING"`; the detection ID is the alert ID). Triage state and updates: `case.*`, `case_alert.update`, `case_alert.set_priority`, `case.comment`. Triage agent verdicts: `investigation.tina.list`, `alert.tina.latest`. The SDK reads `legacy:legacyGetAlert` internally only to return a detection's UDM events from `alert.investigate`. |
| `list_connector_events`, `get_connector_event` | SOAR connector events (`cases/{case}/caseAlerts/{alert}/connectorEvents`) are SOAR's ontology-mapped copy of the events behind a case alert: `mappedEventJson` holds flattened `_fields` and `Extensions`. Checked live 2026-12-31 on Chronicle rule alerts and a SOAR-created alert: the raw `eventJsonData` was empty even with `expandEventJsonData=true`, and `get_connector_event` returned the same fields as the list. Google SecOps events come from UDM events and detection alerts; third-party alert sources fed through SOAR connectors are out of scope for this SDK. | The detection's enriched UDM events: `alert.investigate` (`associated_events`, on by default, read from the linked SIEM alert's `collectionElements`). Entities extracted from those events: `alert.investigate` (`entities`). UDM search around them: `search.udm`, `entity.search_udm`. |
| Watchlists (`v1 …/watchlists`: list, get, create, update, delete) | Not an MCP tool, but a public v1 API considered and declined (2027-01-01). Watchlists feed the Risk Analytics feature, which is little developed and hardly used by customers. The API works (gus-sdl had 2 watchlists). | Hunting from risk: entities matched to Emerging Threats carry UEBA risk scores (`ti.collections.tenant_impact`). |
| Detection-as-code repository sync | Out of scope by design. A Git workflow wraps the SDK's rule primitives: `rule.list` (`all_pages=True`; map files to rules by `display_name`), `rule.get` (full text, revision), `rule.verify`, `rule.create`, `rule.patch`, `rule.deployment.update`, `rule.revisions`, and `rule.retrohunt.run` to test a change against history before merging. | The primitives listed. |
| `fetch_enrichment_actions_details` | The full `alert.enrichment_actions.list` response (`enrichmentAgent:fetchActions`, checked live 2026-12-31) already carries each action's parameters (mandatory flags, defaults), full description and entity types, and `alert.enrich` checks requested actions against it before running them. | `alert.enrichment_actions.list`; `alert.enrich` for validation. |

## Deferred

| MCP tool | Reason | Revisit when |
|---|---|---|
| `get_operation` | No operation the SDK starts can be fetched through it: UDM search operations return `400 parsing operation ID`. Long-running work is exposed per method as typed results instead: `ti.threat_hunt.get` (hunt operations `th-<n>`), `rule.retrohunt.get` (retrohunt operations `oh_<id>`), `detection.coverage.get`. | A long-running API appears that has no typed method. |
| `execute_manual_action` | Runs any SOAR integration action on a case (`legacyCases:executeManualAction`), including destructive response actions such as isolating a host or disabling a user, with no category filter. Enrichment runs through `alert.enrich`, which the platform limits to enrichment actions. Response actions belong in playbooks or remediation plans with approval steps. | A typed, approval-gated path for response actions (for example custom remediation plans) is designed. If added, it needs an explicit allowlist of permitted actions. |
| `fetch_remediation_actions`, `fetch_remediation_actions_details` | `enrichmentAgent:fetchRemediationActions` answered `{}` for every alert tested on 2026-12-31, including alerts whose Remediation Agent plans hold integration actions, so its output cannot be checked yet. | It returns data on a tenant. Meanwhile: plan actions via `case.remediation_plan.actions.list`; analyst actions via `case.remediation_plan.actions.add`, which the platform validates as remediation actions. |

## Notes

- A `legacy:` prefix in an endpoint means the method was ported from the earlier
  `backstory.googleapis.com` API to `chronicle.googleapis.com`. It does **not** mean the
  method is deprecated.
- Remediation plan execution (`remediationPlans/{id}:execute`, checked live 2026-12-31) takes
  `{"actions": [{"action": RemediationAction}]}`, not the `actionId` list the MCP tool
  description shows. A request without `actions` runs every action in the plan; the SDK always
  sends an explicit list. An action without a `name` is added to the plan as an analyst action
  and run; added actions cannot be deleted.
- Forwarders are read-only in the SDK (`forwarder.list`, `forwarder.get`). The official docs mark
  the forwarder component deprecated: end of life January 1, 2027, and no ingestion from it
  after April 1, 2027 (Bindplane is the recommended replacement). The SDK does not create,
  change or delete forwarders, and `log.import` never creates one; the `forwarder` field of
  `logs:import` is optional (it sets the ingestion collector ID), so labels and namespaces are
  the longer-lived way to attribute imported data.
- Detection Engineering (checked live 2026-12-31): the synchronous `evaluateRuleCoverage` is
  deprecated by the platform (400 "use EvaluateRuleCoverageLongRunning instead"), so
  `detection.coverage.evaluate` uses only the long-running call. That call ingests the synthetic
  events into the tenant (documented `simulationId` ingestion label), so it is a confirmed write.
  On gus-sdl it returned 503 after about 60 s for 1, 2 and 10 events, and nothing was ingested;
  the coverage stage is therefore built from the documented shapes and tested offline.
