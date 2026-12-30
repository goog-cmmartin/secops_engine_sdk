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
| `update_security_alert` | Legacy SIEM alert-feedback write (`legacy:legacyUpdateAlert`: status, verdict, priority, reason, root cause, comment). Alert triage is done on cases, and closing a case writes the feedback back to the SIEM alert (observed live: feedback by "Siemplify automation" with the triage agent investigation ID). A direct SIEM-side write can disagree with the case. The MCP tool's documented status and verdict values also differ from those in Google's `secops` SDK. | Case and case-alert updates: `case.update`, `case_alert.update`, `case_alert.set_priority`, `case.comment`. |

## Deferred

| MCP tool | Reason | Revisit when |
|---|---|---|
| `get_operation` | No operation the SDK starts can be fetched through it: UDM search operations return `400 parsing operation ID`. Long-running work will be exposed per method as typed results (for example a retrohunt resource), backed by a shared internal polling helper. | Retrohunt or rule-coverage evaluation is added. |

## Notes

- A `legacy:` prefix in an endpoint means the method was ported from the earlier
  `backstory.googleapis.com` API to `chronicle.googleapis.com`. It does **not** mean the
  method is deprecated.
