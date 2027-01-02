---
id: feature.soar.case_configuration
title: SOAR case configuration (stages, close definitions, tags, fields, grouping)
type: feature
platform: secops_soar
sdk_capabilities:
- case_config.stage.list
- case_config.close_definition.list
- case_config.close_parameter.list
- case_config.tag.search
- case_config.title_settings.get
- case_config.view.search
- case_config.view.get
- case_config.custom_field.search
- case_config.custom_field.get
- case_config.calculated_field.search
- case_config.calculated_field.get
- case_config.alert_grouping.rule.search
- case_config.alert_grouping.rule.get
- case_config.alert_grouping.settings.get
mcp_tools:
- list_case_stage_definitions
- list_case_close_definitions
- list_case_close_dynamic_parameters
- search_case_tag_definitions
- get_case_title_settings
- search_case_views
- get_case_view
- search_custom_fields
- get_custom_field
- search_calculated_fields
- get_calculated_field
- search_alert_grouping_rules
- get_alert_grouping_rule
- get_alert_grouping_settings
related_concepts:
- concept.soar_case_lifecycle
- concept.soc_metrics
status: stable
description: Read-only view of the tenant's case configuration - stages, close reasons and
  root causes, tags, title rules, views, custom and calculated fields, and alert grouping -
  and which case writes depend on it.
generated:
  by: jetski/agent
  at: '2027-01-02T06:45:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-close-cases
  resource: https://cloud.google.com/chronicle/docs/soar/investigate/working-with-cases/how-to-close-cases
  title: Resolve and close cases (Google SecOps documentation)
- id: google-secops-cases-overview
  resource: https://cloud.google.com/chronicle/docs/soar/investigate/working-with-cases/cases-overview
  title: Cases overview (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (case_config domain, 14 queries)
---

# SOAR case configuration

## 1. Purpose and scope
The tenant's case configuration defines the values case writes must use: stage names,
valid close reason and root-cause pairs, tags and grouping. All 14 `case_config.*`
capabilities are read-only queries; the SDK does not change case configuration. Read the
configuration before writing to a case instead of guessing values.

## 2. What each capability tells you

| Capability | Returns | Used by |
|---|---|---|
| `case_config.stage.list` | Ordered stage names | `case.set_stage`, `case.update` |
| `case_config.close_definition.list` | Close reason and root-cause pairs | `case.close` and `case_alert.update` validate against it |
| `case_config.close_parameter.list` | Dynamic fields on the close form | Bulk close does not set custom closure fields |
| `case_config.tag.search` | Tag definitions (match criteria, priority, whether a tag can title a case) | Reading why a case was tagged or titled |
| `case_config.title_settings.get` | Ordered placeholders that build case titles | Explaining case names |
| `case_config.view.search` / `.get` | Case, alert and detection view layouts and widgets | UI questions |
| `case_config.custom_field.search` / `.get` | Custom fields, scopes and option values | Reading custom field values on cases |
| `case_config.calculated_field.search` / `.get` | Calculated field formulas | Same |
| `case_config.alert_grouping.rule.search` / `.get` | Grouping rules (category, grouping type, entity types) | Explaining why alerts share a case |
| `case_config.alert_grouping.settings.get` | Grouping window, alert caps, overflow and fallback settings | Same |

`case_config.tag.search` and `case_config.view.search` default to `limit=100`; compare the
result length with `total_count` and raise the limit when they differ.

## 3. gus-sdl configuration on 2027-01-02
Read live, read-only:
- Stages: Triage, Analysis, Contain, Eradicate, Recover, Review, Close.
- Close definitions: 27 pairs across MALICIOUS, NOT_MALICIOUS, MAINTENANCE and INCONCLUSIVE
  (none for UNKNOWN). Examples: NOT_MALICIOUS with "Normal behavior", "Penetration test",
  "Similar case is already under investigation"; MALICIOUS with "External attack", "System
  blocked the attack". Every reason except INCONCLUSIVE also has "Other".
- Dynamic close parameters: none.
- Tags: 157 definitions (the default limit returned 100).
- Case title: `[Alert.RuleGenerator]`, then `[Case.FirstTagForCaseName]`, then
  `[Alert.Product]`.
- Custom fields: one, "Business Impact" (list: Critical, High, Medium, Low; alert and case
  scope). Calculated fields: none. Views: 91.
- Alert grouping: see `concept.soar_case_lifecycle` (2-hour window, 20 alerts per case,
  entity rule for all alerts, source-identifier rule for `Wiz_Defend`).

## 4. Constraints
- Close definitions are tenant-specific. Don't assume a root cause exists on another tenant;
  `case.close` lists the valid ones when a pair doesn't match.
- Root cause "Other" closes a case but carries no tuning signal (see `concept.soc_metrics`).
- The SDK has no write capability for case configuration; changes go through the SecOps UI.
