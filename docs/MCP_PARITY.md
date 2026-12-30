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
| `list_security_alerts`, `get_security_alert`, `update_security_alert` | Legacy SIEM alert-view tools (`legacy:legacyFetchAlertsView`, `legacy:legacyGetAlert`, `legacy:legacyUpdateAlert`). Alert triage runs through SOAR: every SIEM alert is linked to a SOAR case, and closing the case writes status, verdict and comment back to the SIEM alert (observed live: feedback by "Siemplify automation", triage agent verdicts included). The SIEM alert view is a copy of state SOAR owns, and a direct SIEM-side update can disagree with the case. SecOps has no SIEM-only deployments to cover. | Detections and alerts of a rule: `rule.detections.list` (`alert_state="ALERTING"`; the detection ID is the alert ID). Triage state and updates: `case.*`, `case_alert.update`, `case_alert.set_priority`, `case.comment`. Triage agent verdicts: `investigation.tina.list`, `alert.tina.latest`. |

## Deferred

| MCP tool | Reason | Revisit when |
|---|---|---|
| `get_operation` | No operation the SDK starts can be fetched through it: UDM search operations return `400 parsing operation ID`. Long-running work will be exposed per method as typed results (for example a retrohunt resource), backed by a shared internal polling helper. | Retrohunt or rule-coverage evaluation is added. |

## Notes

- A `legacy:` prefix in an endpoint means the method was ported from the earlier
  `backstory.googleapis.com` API to `chronicle.googleapis.com`. It does **not** mean the
  method is deprecated.
