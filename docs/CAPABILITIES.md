<!-- GENERATED FILE — do not edit by hand. -->
<!-- Regenerate with: python scripts/generate_capabilities_doc.py -->

# Capability Reference

_Generated 2027-01-02 from `engine/registry.py` via `scripts/generate_capabilities_doc.py`._

**304 registered capabilities.** Every capability is exposed to the Python SDK (`engine.facade`) and the CLI. Each also carries a reserved MCP tool name (see the `mcp_tool (proposed)` column) for a planned MCP binding; no MCP server ships today.

## Classification legend

- **kind** — `workflow` (composed, multi-step), `primitive` (single mutating action), `query` (read-only).
- **cardinality** — `single` (one entity), `bounded` (finite/enum set), `unbounded` (open collection; agent must supply a filter — see AGENTS.md Invariant #9).

## Totals

| kind | count |
| :--- | ----: |
| workflow | 55 |
| primitive | 67 |
| query | 182 |
| **total** | **304** |

| cardinality | count |
| :--- | ----: |
| single | 71 |
| bounded | 54 |
| unbounded | 57 |
| (n/a — workflows/primitive) | 122 |

## Workflows

Composed, provenance-tracked operations — the orchestrated behaviors of the engine.

| capability_id | domain | description |
| :--- | :--- | :--- |
| `alert.investigate` | alert | Retrieves a SOAR case alert with its involved entities and, by default, the detection's enriched UDM events from the linked SIEM alert. |
| `case.agentic_response_plan.get` | case | Resolves an AI-driven agentic response plan by either case ID or plan ID. |
| `case.ai_investigate` | case | Executes deep AI-driven case investigation: fetches AI summary, extracts network and user indicators, runs automated UDM searches across Chronicle event logs, and assesses enterprise impact. |
| `case.create_manual` | case | Creates a SOAR case by hand (legacyCases:createManualCase): title, assignee (default the caller's SOAR user), environment (default 'Default Environment'), priority (INFORMATIVE, LOW, MEDIUM, HIGH, CRITICAL), reason, tags and an alert name; optionally attaches detection IDs (up to 100), for example a curated-copy retrohunt's detections. Use it for findings that did not raise an alert. |
| `case.detection.correlate` | case | Pivots across all entities involved in a case, searches UDM for non-alerting detections or matching events, and attaches them as case evidence. |
| `case.get_summary` | case | Requests Gemini AI case summary and polls until generation is complete or timeout. |
| `case.investigate` | case | Aggregates case metadata, security alerts, involved entities, and analyst comments. |
| `case.orchestrate_triage` | case | Batched retrieval, parallel investigation, and automated initial triage assessment for SOAR cases. |
| `case.related_by_entity` | case | Correlates a SOAR case's involved entities across active and historical SOAR cases. |
| `case.timeline` | case | Synthesizes a chronologically ordered event timeline across Case Creation, Alert Detections, Playbook Milestones, Analyst Comments, and Case Updates. |
| `case.triage` | case | End-to-end single case triage: deep investigation, Gemini AI summary, each alert's latest Gemini investigation verdict, title and entity precedent correlation, novelty assessment, and stage transitions. |
| `case_alert.get_recommendation` | case | End-to-end workflow to trigger Gemini AI recommendation generation and poll until completion or failure. |
| `curated_detections.audit_health` | curated_detections | Performs a comprehensive deployment posture audit, detects misconfigurations like broad alerting, identifies top firing rules, and ranks newest/oldest content. |
| `curated_detections.tuning.diagnose` | curated_detections | End-to-end autonomous workflow that analyzes noisy rules, profiles cardinality, cross-references SOAR cases, formulates exclusions, and dry-run tests suppression. |
| `curated_detections.tuning.synthesize` | curated_detections | Synthesizes safe multi-factor exclusions enforcing HITL safety guardrails, compiles candidate rule patches or UDM refinements, and calculates noise reduction projections. |
| `dashboard.audit_health` | dashboard | Audits native dashboards for recent creations, modifications, broken widget queries, empty placeholders, and staleness. |
| `dashboard.get` | dashboard | Retrieves complete composite dashboard graph with layout, batch-resolved charts, and queries. |
| `dashboard.health_check` | dashboard | Executes comprehensive health check for a named dashboard by resolving configuration, executing all widget queries, and generating operational ingestion health summary. |
| `data_table.audit_health` | data_table | Audits Data Tables across the tenant for lifecycle recency, schema integrity, and detection false-negative risks. |
| `entity.identities.resolve` | entity | Groups a case's involved entities into real-world identities (person, host, IP, resource, file) using the Entity Context Graph's merged records, with SecOps alias priority for the canonical key; reports skipped entities (noisy, shared local accounts, not pivotable) and lookup errors. Read-only; bounded lookups for quota. |
| `entity.investigate` | entity | Correlates an indicator across UDM Entity Graph, UDM Events, Enterprise IoC Intelligence, and SOAR Cases. |
| `entity.search_udm` | entity | Executes streaming searches across the native UDM entity graph (graph.entity.*). |
| `event.investigate` | event | Retrieves canonical UDM fields and raw log payload with complete provenance. |
| `feed.audit_health` | feed | Audits and correlates ingestion feed states, Health Hub telemetry, and transport latency. |
| `feed.timestamp_integrity_audit` | feed | Audits log sources for ingestion latency bottlenecks (Δt ≫ 0) and NTP clock skews (Δt < 0), classifies state progression, and synthesizes executive brief. |
| `incident.scope` | case | Builds a case's blast radius from its resolved identities: hosts each user acted on or was targeted on, users on and reaching each host, hosts seen with each IP (first/last seen, event counts, over every alias and case variant), counterparts not yet in the case, open cases sharing identities, and alerts whose playbook waits on a person. Read-only; bounded queries; 7-day window. |
| `ingestion.labels_and_namespaces.analyze` | ingestion | Performs unified hygiene audit across active ingestion labels, UDM namespaces, default untagged telemetry volume, and Data Access Scopes. |
| `integration.instance.delete` | integration | Deletes a configured integration instance with pre-flight dependency guard. |
| `integration.instance.update` | integration | Sets parameter values on an integration instance by reading its parameter list, merging the requested values, and writing it back. |
| `log_cost.analyze` | log | Analyzes ingestion telemetry from Chronicle, isolates bloated log types, models costs across Standard/Enterprise/Enterprise Plus tiers, and synthesizes FinOps recommendations. |
| `mitre.analyze_coverage` | threat_intelligence | Evaluates cached detection rules and live ingestion telemetry against MITRE ATT&CK matrix and threat profiles to determine coverage score and gaps. |
| `mitre.generate_report` | threat_intelligence | Generates an executive Markdown report and tactical gap analysis for MITRE ATT&CK posture. |
| `parser.audit_health` | parser | Audits and correlates SIEM parser states, CBN version drift, extension conflicts, and Health Hub telemetry. |
| `parser.diagnose_unparsed` | parser | Finds unparsed raw logs for a log type and runs them against the active parser to diagnose errors. |
| `playbook.audit_health` | playbook | Audits SOAR playbooks and modular blocks for configuration hygiene, failure spikes, faulted actions, and queue latency using native Playbook Dashboard analytics. |
| `playbook.decay_audit` | playbook | Audits SOAR playbooks and modular nested blocks for 100-pt static resilience, 30-day execution telemetry, Mermaid DAG synthesis, and Firestore persistence. |
| `playbook.update_widget` | playbook | Updates an embedded HTML widget inside a SOAR Playbook's ViewsTemplates and saves the playbook. |
| `rule.audit` | rule | Performs an end-to-end repository audit across custom and curated rules, synchronizing vector embeddings, calculating DPS decay, discovering cross-rule conflicts, and updating Firestore Evidence Fabric. |
| `rule.audit_health` | rule | Audits and correlates Chronicle YARA-L rules, execution errors, latency observability, and detection decay. |
| `rule.conflict.audit` | rule | Performs semantic dual-rule YARA-L logic comparison, identifies REDUNDANCY, OVERLAP, CONTRADICTION, or SCOPE GAPS, and computes Conflict Overlap Score (COS: 0-100). |
| `rule.conflict.batch_audit` | rule | Discovers and ranks semantic rule conflicts across tenant active rules with batch chunking and Evidence Fabric persistence. |
| `rule.curated_copy.create` | rule | Creates (or reuses) a custom-rule copy of a curated rule and keeps it disabled: not live and not alerting, so it uses no rule quota and its retrohunts raise no alerts. update=True refreshes a copy when Content Hub has a newer version. Refuses hidden logic, unprunable outcomes and copies that do not compile. |
| `rule.curated_copy.prepare` | rule | Previews a custom-rule copy of a curated rule (no writes): renamed curated_copy_<name>, source recorded in meta, outcome section pruned to the 20-variable custom-rule limit (condition, risk score and suppression key always kept), compiled with rule.verify, and any existing copy found (outdated if Content Hub changed since). Curated rules cannot be retrohunted; copies can. |
| `rule.curated_copy.retrohunt` | rule | Retrohunts a curated rule through its disabled custom-rule copy (created or reused): runs the copy over the last N hours or a start and end, lists the detections it found, and optionally attaches them to a SOAR case (attach_to_case, for example the case a threat hunt created). Refuses an alerting copy. |
| `rule.decay.audit` | rule | Audits detection rules for compilation breakage, silence, staleness, and unpopulated UDM fields with DPS scoring. |
| `search.from_entity` | search | Translates high-level entity artifacts into canonical UDM query expressions. |
| `search.refine` | search | Refines existing queries by applying structured inclusion/exclusion filters on UDM paths. |
| `search.udm` | search | Validates, initiates, incrementally streams, and manages lifecycle of UDM search queries. |
| `tenant.posture.audit` | siem_settings | Audits tenant configuration posture across root instance, Gemini AI triage, UEBA risk scoring, pipelines, SOAR global settings, and SOC topography. |
| `tenant.profile.generate` | tenant_profiling | Executes deep tenant cartography across graph, identity, and volume to synthesize an attested tenant telemetry profile. |
| `tenant.profile.graph_lineage` | tenant_profiling | Executes native GoogleSQL pipe aggregation against live graph table to map entity resolution provenance and longevity. |
| `tenant.profile.identity_fidelity` | tenant_profiling | Executes native GoogleSQL pipe aggregation against live events to measure distinct user identity density per log type. |
| `tenant.profile.volume_pareto` | tenant_profiling | Executes native GoogleSQL pipe aggregation against live events to rank log sources by raw ingestion volume. |
| `ti.collection.coverage` | threat_intelligence | Lists the curated detection rules that cover a GTI campaign or report, with each rule's title, severity, MITRE tactics and techniques. |
| `ti.emerging_threats.assess` | threat_intelligence | Which Emerging Threats apply to this tenant: collections with tenant IOC matches (ranked by last sighting) plus collections created in the last N days that target the given industries or regions, each with IOC matches, affected entities (UEBA risk), existing cases, covering curated rules, an SDK-defined verdict (ACT_NOW, INVESTIGATE, GAP, COVERED, MONITOR) with a one-line reason, and suggested next steps. |

## All capabilities by domain

### alert  (4: workflow=1, primitive=2, query=1)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `alert.investigate` | workflow | — | `investigate_alert` | Retrieves a SOAR case alert with its involved entities and, by default, the detection's enriched UDM events from the linked SIEM alert. |
| `alert.enrich` | primitive | — | `execute_actions` | Runs SOAR enrichment actions on a SIEM alert's entities after checking each against the alert's enrichment catalog, entity types and parameters; returns a status and result per action. |
| `alert.remediation_plan.generate` | primitive | — | `generate_remediation_plan` | Asks the Remediation Agent (REMa) for a remediation plan for a SIEM alert; returns the existing active plan if there is one, and can wait until the plan is suggested. Runs no actions. |
| `alert.enrichment_actions.list` | query | `bounded` | `fetch_enrichment_actions` | Lists the SOAR enrichment actions configured for a SIEM alert's environment, with parameters, descriptions and supported entity types. |

### case  (36: workflow=12, primitive=15, query=9)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `case.agentic_response_plan.get` | workflow | — | `get_agentic_response_plan` | Resolves an AI-driven agentic response plan by either case ID or plan ID. |
| `case.ai_investigate` | workflow | — | `ai_investigate_case` | Executes deep AI-driven case investigation: fetches AI summary, extracts network and user indicators, runs automated UDM searches across Chronicle event logs, and assesses enterprise impact. |
| `case.create_manual` | workflow | — | `create_manual_case` | Creates a SOAR case by hand (legacyCases:createManualCase): title, assignee (default the caller's SOAR user), environment (default 'Default Environment'), priority (INFORMATIVE, LOW, MEDIUM, HIGH, CRITICAL), reason, tags and an alert name; optionally attaches detection IDs (up to 100), for example a curated-copy retrohunt's detections. Use it for findings that did not raise an alert. |
| `case.detection.correlate` | workflow | — | `correlate_silent_detections` | Pivots across all entities involved in a case, searches UDM for non-alerting detections or matching events, and attaches them as case evidence. |
| `case.get_summary` | workflow | — | `get_case_summary` | Requests Gemini AI case summary and polls until generation is complete or timeout. |
| `case.investigate` | workflow | — | `investigate_case` | Aggregates case metadata, security alerts, involved entities, and analyst comments. |
| `case.orchestrate_triage` | workflow | — | `orchestrate_case_triage` | Batched retrieval, parallel investigation, and automated initial triage assessment for SOAR cases. |
| `case.related_by_entity` | workflow | — | `find_related_cases_by_entity` | Correlates a SOAR case's involved entities across active and historical SOAR cases. |
| `case.timeline` | workflow | — | `get_case_timeline` | Synthesizes a chronologically ordered event timeline across Case Creation, Alert Detections, Playbook Milestones, Analyst Comments, and Case Updates. |
| `case.triage` | workflow | — | `triage_case` | End-to-end single case triage: deep investigation, Gemini AI summary, each alert's latest Gemini investigation verdict, title and entity precedent correlation, novelty assessment, and stage transitions. |
| `case_alert.get_recommendation` | workflow | — | `get_case_alert_recommendation` | End-to-end workflow to trigger Gemini AI recommendation generation and poll until completion or failure. |
| `incident.scope` | workflow | — | `scope_incident` | Builds a case's blast radius from its resolved identities: hosts each user acted on or was targeted on, users on and reaching each host, hosts seen with each IP (first/last seen, event counts, over every alias and case variant), counterparts not yet in the case, open cases sharing identities, and alerts whose playbook waits on a person. Read-only; bounded queries; 7-day window. |
| `case.assign` | primitive | — | `assign_case` | Assigns a SOAR case to a SOC role (@Role) or user GUID. |
| `case.close` | primitive | — | `execute_bulk_close_case` | Closes one or more cases with a close reason, a root cause configured for that reason, and a comment; closes their open alerts. Skips cases already closed and reads back each case's status. |
| `case.comment` | primitive | — | `add_case_comment` | Adds structured analyst investigation comments to a SOAR case. |
| `case.evidence.attach` | primitive | — | `attach_case_evidence` | Batch attaches evidence items (detections, events, alerts) to a Google SecOps case. |
| `case.evidence.detach` | primitive | — | `detach_case_evidence` | Batch detaches evidence items from a Google SecOps case. |
| `case.get_or_create_summary` | primitive | — | `get_or_create_case_summary` | Gets or initiates generation of a Gemini AI-driven overview, reasons, and next steps for a SOAR case. |
| `case.remediation_plan.actions.add` | primitive | — | `add_remediation_plan_actions` | Adds analyst-chosen actions to a suggested REMa plan and runs them in the same call (the platform has no add-without-run); the integration must have a configured instance, and added actions cannot be removed. |
| `case.remediation_plan.execute` | primitive | — | `execute_remediation_plan` | Runs selected actions of a suggested REMa plan against their integrations, after checking they belong to the plan; never runs a whole plan implicitly. Returns the run summary and each action's execution record. |
| `case.reopen` | primitive | — | `reopen_cases` | Reopens closed cases with a comment; skips cases that are not closed and reads back each case's status. |
| `case.set_incident` | primitive | — | `set_case_incident` | Marks or unmarks a SOAR case as an incident. |
| `case.set_stage` | primitive | — | `set_case_stage` | Updates the lifecycle stage of a SOAR case. |
| `case.update` | primitive | — | `update_case` | Mutates case attributes such as assignee, stage, incident flag, or priority. |
| `case_alert.create_recommendation` | primitive | — | `create_case_alert_recommendation` | Initiates asynchronous generation of a Gemini AI recommendation for a case alert. |
| `case_alert.set_priority` | primitive | — | `set_case_alert_priority` | Updates the priority level of a specific case alert. |
| `case_alert.update` | primitive | — | `update_case_alert` | Mutates case alert attributes such as priority, or closes an alert with a reason, root cause and comment (not the last open alert of a case). |
| `case.get_wall` | query | `unbounded` | `get_case_wall` | Retrieves the complete SOAR case activity stream including status changes, tag updates, and playbook execution steps. |
| `case.list` | query | `unbounded` | `list_cases` | Lists SOAR cases from the native cases collection with exact open/closed status, environment, priority, stage, assignee, important and incident filters, no time window, paginated up to a caller bound. |
| `case.list_comments` | query | `unbounded` | `list_case_comments` | Lists all analyst comments and AI assessment notes for a SOAR case. |
| `case.remediation_plan.actions.list` | query | `bounded` | `list_remediation_plan_actions` | Lists every action in one Remediation Agent (REMa) plan (AI-suggested or analyst-added) with target entities, parameters, reasoning, status and risk score, plus the plan's case/alert context and, by default, whether each action's integration instance exists and is reported configured, and each action's latest execution result. Not the actions available in the environment. |
| `case.remediation_plan.executions.list` | query | `bounded` | `list_remediation_action_executions` | Lists execution records of a REMa plan's actions (state, result message, plan run), latest per action or the full history. |
| `case.remediation_plan.get` | query | `single` | `get_remediation_plan` | Fetches a specific AI-generated agentic response / remediation plan by plan ID or resource name. |
| `case.remediation_plan.list` | query | `unbounded` | `list_remediation_plans` | Lists AI-generated agentic response / remediation plans for cases and alerts. Unfiltered lists return the oldest plans first (warned); filter by case or SIEM alert. |
| `case.search` | query | `unbounded` | `search_cases` | Searches, lists, and filters SOAR cases across time ranges, status, priority, and stages. |
| `case_alert.fetch_recommendation` | query | `single` | `fetch_case_alert_recommendation` | Fetches a previously generated Gemini AI recommendation for a case alert by recommendation ID. |

### case_config  (14: query=14)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `case_config.alert_grouping.rule.get` | query | `single` | `get_alert_grouping_rule` | Retrieves deep inspection of a single alert grouping rule including entity types and category details. |
| `case_config.alert_grouping.rule.search` | query | `unbounded` | `search_alert_grouping_rules` | Discovers and filters SOAR alert grouping rules determining case clustering. |
| `case_config.alert_grouping.settings.get` | query | `single` | `get_alert_grouping_settings` | Retrieves global SOAR alert grouping configuration parameters including timeframes and algorithms. |
| `case_config.calculated_field.get` | query | `single` | `get_calculated_field` | Retrieves deep inspection of a single calculated field definition. |
| `case_config.calculated_field.search` | query | `unbounded` | `search_calculated_fields` | Lists and filters calculated field formula definitions. |
| `case_config.close_definition.list` | query | `bounded` | `list_case_close_definitions` | Catalogs predefined close reasons and root causes for closing cases. |
| `case_config.close_parameter.list` | query | `bounded` | `list_case_close_dynamic_parameters` | Discovers dynamic form fields and custom field schemas required when closing cases. |
| `case_config.custom_field.get` | query | `single` | `get_custom_field` | Retrieves deep inspection of a single custom field definition and ordered option values. |
| `case_config.custom_field.search` | query | `unbounded` | `search_custom_fields` | Lists and filters custom typed fields across Case and Alert scopes. |
| `case_config.stage.list` | query | `bounded` | `list_case_stage_definitions` | Lists ordered SOC case lifecycle pipeline stages. |
| `case_config.tag.search` | query | `unbounded` | `search_case_tag_definitions` | Discovers and filters case tag classification rules and criteria. |
| `case_config.title_settings.get` | query | `single` | `get_case_title_settings` | Retrieves priority rules for automated SOAR case naming. |
| `case_config.view.get` | query | `single` | `get_case_view` | Retrieves deep inspection of a specific view layout template and widget hierarchy. |
| `case_config.view.search` | query | `unbounded` | `search_case_views` | Discovers and filters layout view templates for Cases, Alerts, and Detections. |

### content_pack  (3: query=3)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `content_pack.categories` | query | `bounded` | `list_content_pack_categories` | Discovers and aggregates the taxonomy of Content Hub categories with pack counts. |
| `content_pack.get` | query | `single` | `get_content_pack` | Retrieves complete Content Pack details and bundled playbooks, integrations, dashboards, rulesets, and queries. |
| `content_pack.search` | query | `unbounded` | `search_content_packs` | Searches, lists, and filters Content Hub Marketplace Content Packs across categories and pack types. |

### curated_detections  (19: workflow=3, primitive=3, query=13)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `curated_detections.audit_health` | workflow | — | `audit_curated_detections_health` | Performs a comprehensive deployment posture audit, detects misconfigurations like broad alerting, identifies top firing rules, and ranks newest/oldest content. |
| `curated_detections.tuning.diagnose` | workflow | — | `tune_detection` | End-to-end autonomous workflow that analyzes noisy rules, profiles cardinality, cross-references SOAR cases, formulates exclusions, and dry-run tests suppression. |
| `curated_detections.tuning.synthesize` | workflow | — | `synthesize_detection_tuning` | Synthesizes safe multi-factor exclusions enforcing HITL safety guardrails, compiles candidate rule patches or UDM refinements, and calculates noise reduction projections. |
| `curated_detections.refinements.create` | primitive | — | `create_findings_refinement` | Creates a new UDM findings refinement exclusion for curated rules or tenant-wide detections. |
| `curated_detections.refinements.delete` | primitive | — | `delete_findings_refinement` | Removes an active UDM findings refinement exclusion. |
| `curated_detections.set_deployment` | primitive | — | `set_curated_ruleset_deployment` | Updates enabled and alerting states for a Curated Rule Set precision deployment. |
| `curated_detections.deployments.list` | query | `bounded` | `list_curated_rule_set_deployments` | Lists every curated rule set BROAD/PRECISE deployment (enabled, alerting) in one bulk call, optionally joined with rule set display names. |
| `curated_detections.get_rule` | query | `single` | `get_curated_rule` | Retrieves an individual Curated Rule, its MITRE techniques, false positives, and raw YARA-L logic. |
| `curated_detections.get_ruleset` | query | `single` | `get_curated_ruleset` | Deep-inspects a Curated Rule Set, its broad/precise deployments, member rules, and detection telemetry. |
| `curated_detections.metrics` | query | `single` | `get_curated_detection_metrics` | Aggregates detection firing counts and retrieves tenant-wide rule quotas and telemetry. |
| `curated_detections.refinements.list` | query | `bounded` | `list_findings_refinements` | Lists active UDM findings refinements and detection exclusions across the tenant. |
| `curated_detections.refinements.test` | query | `bounded` | `test_findings_refinement` | Simulates and dry-runs an exclusion query against historical detections to compute noise suppression ratio. |
| `curated_detections.rules.list` | query | `bounded` | `list_curated_rules` | Lists individual Google-curated rules with page-token pagination (slow endpoint; cache results). |
| `curated_detections.rulesets.list` | query | `unbounded` | `list_curated_rulesets` | Lists Curated Rule Sets with page-token pagination (all_pages / max_results). |
| `curated_detections.search_rulesets` | query | `unbounded` | `search_curated_rulesets` | Discovers and searches Google SecOps Curated Rule Sets with MITRE ATT&CK mappings and log sources. |
| `curated_detections.tuning.case_history` | query | `bounded` | `cross_reference_rule_cases` | Cross-references historical SOAR cases associated with a detection rule to extract analyst resolutions and root causes. |
| `curated_detections.tuning.entity_cardinality` | query | `bounded` | `analyze_entity_cardinality` | Profiles multi-dimensional entity subfield distributions (IPs, hostnames, users, processes, DNS) for a detection rule. |
| `curated_detections.tuning.samples` | query | `bounded` | `sample_detection_events` | Pulls correlated multi-attribute detection tuples (user + command + host + IP) from detection collection elements. |
| `curated_detections.tuning.top_noisy_rules` | query | `bounded` | `find_top_noisy_rules` | Aggregates and ranks top firing detection rules with alert state, volume, and Google vs Customer rule classification. |

### dashboard  (13: workflow=3, primitive=7, query=3)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `dashboard.audit_health` | workflow | — | `audit_dashboard_health` | Audits native dashboards for recent creations, modifications, broken widget queries, empty placeholders, and staleness. |
| `dashboard.get` | workflow | — | `get_dashboard` | Retrieves complete composite dashboard graph with layout, batch-resolved charts, and queries. |
| `dashboard.health_check` | workflow | — | `run_dashboard_health_check` | Executes comprehensive health check for a named dashboard by resolving configuration, executing all widget queries, and generating operational ingestion health summary. |
| `dashboard.chart.add` | primitive | — | `add_dashboard_chart` | Adds a chart widget (visualization, markdown, or button) and optional query to a Native Dashboard. |
| `dashboard.chart.remove` | primitive | — | `remove_dashboard_chart` | Removes a chart from a Native Dashboard. |
| `dashboard.chart.update` | primitive | — | `update_dashboard_chart` | Updates an existing DashboardChart and/or its associated DashboardQuery. |
| `dashboard.create` | primitive | — | `create_dashboard` | Creates a new Native Dashboard in Google SecOps. |
| `dashboard.delete` | primitive | — | `delete_dashboard` | Deletes a Native Dashboard by ID. |
| `dashboard.duplicate` | primitive | — | `duplicate_dashboard` | Duplicates an existing Native Dashboard under a new display name. |
| `dashboard.update` | primitive | — | `update_dashboard` | Updates an existing Native Dashboard's display name, description, filters, or chart layouts. |
| `dashboard.execute_query` | query | `bounded` | `execute_dashboard_query` | Executes a dashboard widget query against live telemetry and transforms columnar results into tabular records. |
| `dashboard.search` | query | `unbounded` | `search_dashboards` | Searches, lists, and filters native dashboards configured in Google SecOps. |
| `dashboard.validate_query` | query | `bounded` | `validate_dashboard_query` | Validates statistical / dashboard widget query syntax against the live Google SecOps query compiler. |

### data_rbac  (5: query=5)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `data_rbac.environment.search` | query | `unbounded` | `search_environment_scopes` | Discovers SOAR multi-tenant environments and inspects their bound Data Access Scopes. |
| `data_rbac.label.get` | query | `single` | `get_data_access_label` | Retrieves full configuration of a Data Access Label including UDM filter expression. |
| `data_rbac.label.search` | query | `unbounded` | `search_data_access_labels` | Discovers Data Access Labels and their associated UDM filter query definitions. |
| `data_rbac.scope.get` | query | `single` | `get_data_access_scope` | Retrieves deep configuration of a Data Access Scope including label attachments. |
| `data_rbac.scope.search` | query | `unbounded` | `search_data_access_scopes` | Discovers and filters Data Access RBAC Scopes and allow/deny label counts. |

### data_table  (10: workflow=1, primitive=6, query=3)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `data_table.audit_health` | workflow | — | `audit_data_tables` | Audits Data Tables across the tenant for lifecycle recency, schema integrity, and detection false-negative risks. |
| `data_table.add_rows` | primitive | — | `add_data_table_rows` | Creates or appends rows in bulk to a Chronicle SIEM Data Table. |
| `data_table.create` | primitive | — | `create_data_table` | Creates a new structured Data Table with typed column definitions in Chronicle SIEM. |
| `data_table.delete` | primitive | — | `delete_data_table` | Deletes a structured Data Table from Chronicle SIEM. The API refuses a table that still has rows unless force=True, which deletes the rows too. |
| `data_table.delete_row` | primitive | — | `delete_data_table_row` | Deletes a single row from a Chronicle SIEM Data Table by row ID. |
| `data_table.delete_rows` | primitive | — | `delete_data_table_rows` | Deletes many rows from a Chronicle SIEM Data Table by row ID or row name, 1,000 per bulkDelete request (v1beta). Use it instead of data_table.delete_row for more than a few rows: per-row deletes have a per-minute quota. |
| `data_table.patch` | primitive | — | `patch_data_table` | Updates description, TTL, or scope info of an existing Chronicle SIEM Data Table. |
| `data_table.get` | query | `single` | `get_data_table` | Retrieves schema, columns, TTL, and metadata for a Chronicle SIEM Data Table. |
| `data_table.list` | query | `bounded` | `list_data_tables` | Lists all structured Data Tables defined in Chronicle SIEM. |
| `data_table.list_rows` | query | `unbounded` | `list_data_table_rows` | Queries and filters rows contained within a Chronicle SIEM Data Table. |

### detection_engineering  (1: primitive=1)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `mitre.sync_cache` | primitive | — | `sync_mitre_rules_cache` | Synchronizes customer and curated Google SecOps detection rules into Firestore cache with parsed MITRE technique IDs and tactics. |

### enrichment  (3: query=3)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `enrichment.combination.list` | query | `unbounded` | `list_enrichment_combinations` | Discovers available enrichment types, target log types, and enrichment sources. |
| `enrichment.control.get` | query | `single` | `get_enrichment_control` | Retrieves full configuration and timing rules for a deployed enrichment control. |
| `enrichment.control.search` | query | `unbounded` | `search_enrichment_controls` | Discovers and filters deployed enrichment controls that restrict entity enrichments. |

### entity  (4: workflow=3, query=1)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `entity.identities.resolve` | workflow | — | `resolve_case_identities` | Groups a case's involved entities into real-world identities (person, host, IP, resource, file) using the Entity Context Graph's merged records, with SecOps alias priority for the canonical key; reports skipped entities (noisy, shared local accounts, not pivotable) and lookup errors. Read-only; bounded lookups for quota. |
| `entity.investigate` | workflow | — | `investigate_entity` | Correlates an indicator across UDM Entity Graph, UDM Events, Enterprise IoC Intelligence, and SOAR Cases. |
| `entity.search_udm` | workflow | — | `search_entity_udm` | Executes streaming searches across the native UDM entity graph (graph.entity.*). |
| `entity.summarize` | query | `single` | `summarize_entity` | Retrieves entity timeline intervals, prevalence metrics, and metadata. |

### event  (1: workflow=1)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `event.investigate` | workflow | — | `investigate_event` | Retrieves canonical UDM fields and raw log payload with complete provenance. |

### feed  (17: workflow=2, primitive=8, query=7)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `feed.audit_health` | workflow | — | `audit_feed_health` | Audits and correlates ingestion feed states, Health Hub telemetry, and transport latency. |
| `feed.timestamp_integrity_audit` | workflow | — | `audit_timestamp_integrity` | Audits log sources for ingestion latency bottlenecks (Δt ≫ 0) and NTP clock skews (Δt < 0), classifies state progression, and synthesizes executive brief. |
| `event.import_udm` | primitive | — | `import_udm_events` | Imports UDM events directly (no parser); every event needs metadata.eventTimestamp and eventType, and one invalid event rejects the request. Can verify arrival via a UDM query. Imported events are permanent and are evaluated by detection rules. |
| `feed.create` | primitive | — | `create_feed` | Creates an ingestion feed (ACTIVE immediately) from a source type, log type and settings checked against the feed schema (required fields, settings key); credentials are redacted in results. |
| `feed.delete` | primitive | — | `delete_feed` | Permanently deletes a feed and stops its ingestion; requires confirm=True and returns the deleted configuration (credentials redacted). |
| `feed.disable` | primitive | — | `disable_feed` | Disables (pauses) a feed; no-op when already INACTIVE. |
| `feed.enable` | primitive | — | `enable_feed` | Enables (resumes) a feed; no-op when already ACTIVE. |
| `feed.generate_secret` | primitive | — | `generate_feed_secret` | Generates (rotates) the secret of an HTTPS push feed; requires confirm_rotation=True because the previous secret stops working. The secret is returned once. |
| `feed.update` | primitive | — | `update_feed` | Updates a feed's display name, settings, namespace or labels with a derived update mask (or feed_patch + update_mask); state changes go through enable/disable. |
| `log.import` | primitive | — | `import_logs` | Imports raw log lines for one log type (parsed by its parser), with optional forwarder, namespace and labels; can verify arrival via raw log search. Imported data is permanent and is evaluated by detection rules. |
| `feed.get` | query | `single` | `get_feed` | Retrieves full configuration details and source parameters for an ingestion feed. |
| `feed.get_timestamp_integrity` | query | `single` | `get_latest_timestamp_integrity` | Retrieves latest stored timestamp integrity baseline and progression metrics from Evidence Fabric. |
| `feed.search` | query | `unbounded` | `search_feeds` | Searches, lists, and filters push/pull ingestion feeds across source types and log types. |
| `feed_schema.list_log_types` | query | `unbounded` | `list_feed_log_type_schemas` | Lists log types supported by a specific feed source with lean payload handling. |
| `feed_schema.list_sources` | query | `bounded` | `list_feed_source_type_schemas` | Lists all supported feed source types and collection mechanisms. |
| `forwarder.get` | query | `single` | `get_forwarder` | Gets one forwarder by ID or resource name (read-only). |
| `forwarder.list` | query | `bounded` | `list_forwarders` | Lists forwarders (read-only; the forwarder component is deprecated, end of life January 2027), for attributing imported logs. |

### gcp_logging  (1: query=1)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `gcp_logging.search` | query | `bounded` | `query_gcp_cloud_logging` | Queries Google Cloud Logging for SecOps audit, error, parser, and forwarder telemetry via ADC. |

### gcp_monitoring  (1: query=1)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `gcp_monitoring.time_series` | query | `bounded` | `query_gcp_cloud_metrics` | Queries Google Cloud Monitoring time series for Chronicle ingestion, normalizer, agent, and API metrics. |

### gcp_status  (2: query=2)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `gcp_status.incidents.query` | query | `bounded` | `query_cloud_status_incidents` | Queries Google Cloud Security Status feed for active and historical disruptions, maintenance, and outages affecting Google SecOps. |
| `gcp_status.report.audit` | query | `single` | `audit_cloud_service_status` | Audits overall Google SecOps service health, active incidents, recent resolutions, and regional impact from Google Cloud Status. |

### identity  (3: query=3)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `identity.custom_roles.list` | query | `bounded` | `get_chronicle_custom_roles` | Discovers custom GCP IAM roles within the project granting chronicle.* permissions. |
| `identity.iam.bindings` | query | `bounded` | `get_chronicle_iam_bindings` | Inspects project IAM policy for predefined Chronicle roles and custom role assignments. |
| `identity.inventory.report` | query | `single` | `fetch_inventory_identity_report` | Retrieves identity access insights and workforce pool assignments from SecOps Inventory. |

### ingestion  (4: workflow=1, query=3)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `ingestion.labels_and_namespaces.analyze` | workflow | — | `analyze_labels_and_namespaces` | Performs unified hygiene audit across active ingestion labels, UDM namespaces, default untagged telemetry volume, and Data Access Scopes. |
| `ingestion.labels.analyze` | query | `single` | `analyze_ingestion_labels` | Analyzes active ingestion labels across log types via native GoogleSQL, classifying auto-generated vs custom tags. |
| `ingestion.namespaces.analyze` | query | `single` | `analyze_namespaces` | Analyzes active UDM namespaces and flags potential RFC 1918 overlapping IP collisions across network telemetry. |
| `ingestion.rbac_alignment.audit` | query | `single` | `audit_data_rbac_alignment` | Audits Data Access Labels against active telemetry tags and namespaces, detecting unreferenced or broken scoping rules. |

### integration  (9: workflow=2, primitive=1, query=6)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `integration.instance.delete` | workflow | — | `delete_integration_instance` | Deletes a configured integration instance with pre-flight dependency guard. |
| `integration.instance.update` | workflow | — | `update_integration_instance` | Sets parameter values on an integration instance by reading its parameter list, merging the requested values, and writing it back. |
| `integration.instance.create` | primitive | — | `create_integration_instance` | Creates an integration instance scoped to one SOAR environment with the integration's default parameter values. |
| `integration.actions.list` | query | `bounded` | `list_integration_actions` | Lists the actions defined by installed SOAR integrations (one integration or all with '-'), with typed filters (custom, enabled, display name) and, by default, whether each action's integration has a configured instance and in which environments, so only runnable actions are chosen. Action scripts are excluded unless requested. |
| `integration.get` | query | `single` | `get_integration` | Retrieves complete integration details, instances, remote agents, and documentation. |
| `integration.instance.affected_items` | query | `unbounded` | `get_integration_instance_affected_items` | Resolves affected playbooks and downstream items before instance deletion. |
| `integration.instances` | query | `unbounded` | `list_integration_instances` | Lists configured integration instances across environments or specific integrations. |
| `integration.remote_agents` | query | `unbounded` | `list_remote_agents` | Lists remote proxy execution agents and their supported environments. |
| `integration.search` | query | `unbounded` | `search_integrations` | Searches, lists, and filters SOAR integrations across environments, status, and certification. |

### investigation  (4: primitive=1, query=3)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `investigation.trigger` | primitive | — | `trigger_investigation` | Starts a manual Gemini Triage Agent investigation on a SIEM alert (de_ ID, SOAR case alert identifier, or CaseAlertSummary); refuses while one is running, optionally waits for the verdict. Writes the investigation ID back to the alert's feedback. |
| `alert.tina.latest` | query | `single` | `get_alert_latest_tina_investigation` | Retrieves the most recent Gemini TINA investigation associated with a specific alert ID. |
| `investigation.tina.get` | query | `single` | `get_tina_investigation` | Retrieves a complete Gemini TINA investigation report including verdict, summary, confidence, and all executed reasoning and search steps. |
| `investigation.tina.list` | query | `unbounded` | `list_tina_investigations` | Lists and paginates autonomous Gemini Triage & Investigation Agent (TINA) investigations with verdicts and metadata. |

### ioc  (1: query=1)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `ioc.search_enterprise` | query | `bounded` | `search_enterprise_iocs` | Searches enterprise IoC matches and Mandiant breach intelligence for indicators. |

### job  (7: primitive=3, query=4)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `job.instance.create` | primitive | — | `create_job_instance` | Creates a new scheduled runtime SOAR job instance under a job definition. |
| `job.instance.update` | primitive | — | `update_job_instance` | Updates a configured runtime SOAR job instance (script, schedule, parameters, or enabled status). |
| `job.update` | primitive | — | `update_job` | Updates a SOAR scheduled job definition (script, description, enabled, parameters) and optionally syncs script changes to its active job instances. |
| `job.get` | query | `single` | `get_job` | Retrieves complete job details, deployed runtime instances, and recent execution logs. |
| `job.instances` | query | `unbounded` | `list_job_instances` | Lists runtime job instances deployed across environments or specific jobs. |
| `job.logs` | query | `unbounded` | `get_job_instance_logs` | Retrieves execution run records and output logs for a job instance. |
| `job.search` | query | `unbounded` | `search_jobs` | Searches, lists, and filters SOAR scheduled jobs across integrations and execution schedules. |

### log  (5: workflow=1, query=4)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `log_cost.analyze` | workflow | — | `analyze_log_costs` | Analyzes ingestion telemetry from Chronicle, isolates bloated log types, models costs across Standard/Enterprise/Enterprise Plus tiers, and synthesizes FinOps recommendations. |
| `log.product_sources.stats` | query | `bounded` | `query_product_source_stats` | Queries product log sources, data ingestion volumes, and active sources in the tenant. |
| `log.query.validate_query` | query | `bounded` | `validate_raw_log_query` | Validates raw log search query syntax against Chronicle query compiler. |
| `log.raw_logs.search` | query | `unbounded` | `search_raw_logs` | Searches unparsed or unnormalized raw log records matching queries, log types, and time ranges. |
| `log_cost.get_latest` | query | `single` | `get_latest_log_costs` | Retrieves the most recent log cost and FinOps analysis report from Evidence Fabric. |

### marketplace_integration  (5: primitive=1, query=4)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `marketplace_integration.install` | primitive | — | `install_marketplace_integration` | Installs a Marketplace Response Integration into the tenant without creating instances or storing credentials. |
| `marketplace_integration.affected_items` | query | `unbounded` | `get_marketplace_integration_affected_items` | Resolves affected environment instances and active playbooks before integration modifications. |
| `marketplace_integration.diff` | query | `single` | `get_marketplace_integration_diff` | Compares commercial upgrade differences and overrides between installed and target versions. |
| `marketplace_integration.get` | query | `single` | `get_marketplace_integration` | Retrieves complete integration composite, actions, connectors, jobs, managers, and release notes. |
| `marketplace_integration.search` | query | `unbounded` | `search_marketplace_integrations` | Discovers, searches, and filters Marketplace Response Integrations across categories and update states. |

### operational_intelligence  (4: query=4)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `soc.briefing.entity_dossier` | query | `single` | `get_composite_entity_dossier` | Synthesizes cross-agent factual assertions, health statuses, linked issues, and knowledge gaps for a specific operational entity. |
| `soc.briefing.posture_snapshot` | query | `single` | `generate_posture_snapshot` | Compiles complete tenant operational posture, subsystem health indicators, assertion freshness distributions, and surfaced Knowledge Gaps. |
| `soc.briefing.shift_handover` | query | `single` | `generate_shift_briefing` | Deterministically aggregates work queue deltas, resolved issues, active agent leases, applied changes, and verified healthy baselines into a shift briefing. |
| `soc.metrics` | query | `bounded` | `get_soc_metrics` | SOC KPIs for cases created in the last N days (default 7, up to 90): MTTD, MTTA, MTTC, MTTR and ingestion latency (median, p90, mean, completion rate), split by priority, with outcome mix, signal-to-noise per rule, automation rate, closure mix, reopens, SLA breaches, open workload per assignee or role queue, and the built-in SOAR MTTA/MTTR for reference. Definitions (first action, containment and resolved stages, outcome tags) are configurable and checked against the tenant's stages and tags. Filters: environment, priority, outcome, rule. end_time (ISO 8601) ends the window for calendar-week reports; later actions on those cases still count. |

### parser  (17: workflow=2, primitive=8, query=7)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `parser.audit_health` | workflow | — | `audit_parser_health` | Audits and correlates SIEM parser states, CBN version drift, extension conflicts, and Health Hub telemetry. |
| `parser.diagnose_unparsed` | workflow | — | `diagnose_unparsed_logs` | Finds unparsed raw logs for a log type and runs them against the active parser to diagnose errors. |
| `parser.activate` | primitive | — | `activate_parser` | Activates a parser for its log type after its validation finishes; refuses a FAIL verdict unless forced. The previously active custom parser is deactivated by the server. |
| `parser.copy` | primitive | — | `copy_parser` | Copies a Google prebuilt parser into a custom parser. The copy becomes ACTIVE immediately and replaces the prebuilt parser until deactivated; requires confirm_activation=True. |
| `parser.create` | primitive | — | `create_parser` | Creates an INACTIVE custom parser for a log type from plain-text parser (CBN) code, optionally testing sample logs first, and waits for server validation (PASS/FAIL). |
| `parser.deactivate` | primitive | — | `deactivate_parser` | Deactivates an ACTIVE parser. Deactivating a custom parser falls back to the prebuilt parser; with no prebuilt parser (logs would go unparsed) or for a prebuilt parser it needs force. |
| `parser.delete` | primitive | — | `delete_parser` | Deletes a CUSTOM parser; an ACTIVE parser needs force=True. Prebuilt parsers are refused. |
| `parser.extensions.activate` | primitive | — | `activate_parser_extension` | Makes a validated (or validation-skipped) parser extension LIVE; the previously LIVE extension for the log type becomes ARCHIVED. REJECTED extensions are refused unless forced. |
| `parser.extensions.create` | primitive | — | `create_parser_extension` | Creates a parser extension (CBN snippet + sample log) for a log type after a dry run against the active parser, and waits for server validation (VALIDATED / REJECTED, with error messages). JavaScript 'code' snippets are refused; validation_skipped for log types without recent logs. |
| `parser.extensions.delete` | primitive | — | `delete_parser_extension` | Deletes a parser extension, LIVE included (extensions have no deactivate). |
| `parser.extensions.get` | query | `single` | `get_parser_extension` | Retrieves full parser extension configuration, decoded snippet, and test log. |
| `parser.extensions.search` | query | `unbounded` | `search_parser_extensions` | Discovers parser extensions and dynamic parsing configurations across log types. |
| `parser.get` | query | `single` | `get_parser` | Retrieves complete parser metadata and decoded Logstash CBN filter code. |
| `parser.log_type_setting.get` | query | `single` | `get_log_type_setting` | Retrieves autonomous parsing settings and extraction type for a specific log type. |
| `parser.log_types.list` | query | `unbounded` | `list_log_types` | Discovers and filters supported ingestion log types cataloged in Google SecOps. |
| `parser.run` | query | `bounded` | `run_parser` | Executes a Logstash CBN parser configuration against a raw log string. |
| `parser.search` | query | `unbounded` | `search_parsers` | Discovers and filters parsers across log types with creator and state filters. |

### playbook  (10: workflow=3, primitive=3, query=4)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `playbook.audit_health` | workflow | — | `audit_soar_playbook_health` | Audits SOAR playbooks and modular blocks for configuration hygiene, failure spikes, faulted actions, and queue latency using native Playbook Dashboard analytics. |
| `playbook.decay_audit` | workflow | — | `audit_playbook_decay` | Audits SOAR playbooks and modular nested blocks for 100-pt static resilience, 30-day execution telemetry, Mermaid DAG synthesis, and Firestore persistence. |
| `playbook.update_widget` | workflow | — | `update_playbook_widget` | Updates an embedded HTML widget inside a SOAR Playbook's ViewsTemplates and saves the playbook. |
| `playbook.attach` | primitive | — | `attach_playbook_to_alert` | Manually attaches and starts a playbook on one alert of a case. |
| `playbook.delete` | primitive | — | `delete_playbooks` | Deletes one or more SOAR playbooks by UUID identifier, numeric ID, or name. |
| `playbook.save` | primitive | — | `save_playbook` | Creates or updates a SOAR playbook or block workflow definition with automatic category ID/name synchronization. |
| `playbook.categories` | query | `bounded` | `list_playbook_categories` | Lists all SOAR Playbook folder categories. |
| `playbook.get` | query | `single` | `get_playbook` | Retrieves complete playbook definition, trigger conditions, and step execution DAG. |
| `playbook.instances` | query | `unbounded` | `get_alert_playbook_instances` | Retrieves authoritative per-alert playbook run instances and the executed step DAG. |
| `playbook.search` | query | `unbounded` | `search_playbooks` | Searches, lists, and filters SOAR playbooks across categories, triggers, and environments. |

### preview_feature  (2: query=2)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `preview_feature.get` | query | `single` | `get_preview_feature` | Retrieves specific preview feature configuration, documentation, and retirement dates. |
| `preview_feature.list` | query | `unbounded` | `list_preview_features` | Discovers customer preview feature flags, enablement states, retirement schedules, and docs. |

### rule  (34: workflow=8, primitive=7, query=19)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `rule.audit` | workflow | — | `audit_rules` | Performs an end-to-end repository audit across custom and curated rules, synchronizing vector embeddings, calculating DPS decay, discovering cross-rule conflicts, and updating Firestore Evidence Fabric. |
| `rule.audit_health` | workflow | — | `audit_rule_health` | Audits and correlates Chronicle YARA-L rules, execution errors, latency observability, and detection decay. |
| `rule.conflict.audit` | workflow | — | `audit_rule_conflicts` | Performs semantic dual-rule YARA-L logic comparison, identifies REDUNDANCY, OVERLAP, CONTRADICTION, or SCOPE GAPS, and computes Conflict Overlap Score (COS: 0-100). |
| `rule.conflict.batch_audit` | workflow | — | `batch_audit_rule_conflicts` | Discovers and ranks semantic rule conflicts across tenant active rules with batch chunking and Evidence Fabric persistence. |
| `rule.curated_copy.create` | workflow | — | `create_curated_rule_copy` | Creates (or reuses) a custom-rule copy of a curated rule and keeps it disabled: not live and not alerting, so it uses no rule quota and its retrohunts raise no alerts. update=True refreshes a copy when Content Hub has a newer version. Refuses hidden logic, unprunable outcomes and copies that do not compile. |
| `rule.curated_copy.prepare` | workflow | — | `prepare_curated_rule_copy` | Previews a custom-rule copy of a curated rule (no writes): renamed curated_copy_<name>, source recorded in meta, outcome section pruned to the 20-variable custom-rule limit (condition, risk score and suppression key always kept), compiled with rule.verify, and any existing copy found (outdated if Content Hub changed since). Curated rules cannot be retrohunted; copies can. |
| `rule.curated_copy.retrohunt` | workflow | — | `retrohunt_curated_rule` | Retrohunts a curated rule through its disabled custom-rule copy (created or reused): runs the copy over the last N hours or a start and end, lists the detections it found, and optionally attaches them to a SOAR case (attach_to_case, for example the case a threat hunt created). Refuses an alerting copy. |
| `rule.decay.audit` | workflow | — | `audit_rule_decay` | Audits detection rules for compilation breakage, silence, staleness, and unpopulated UDM fields with DPS scoring. |
| `detection.coverage.evaluate` | primitive | — | `evaluate_rule_coverage_long_running` | Evaluates which tenant rules match one TDO's synthetic events (long-running; polls to completion). Ingests the events into the tenant for evaluation. |
| `rule.create` | primitive | — | `create_rule` | Creates a new YARA-L detection rule in Chronicle SIEM. |
| `rule.delete` | primitive | — | `delete_rule` | Deletes a custom detection rule from Chronicle SIEM. |
| `rule.deployment.update` | primitive | — | `update_rule_deployment` | Updates deployment properties (enabled, alerting, frequency) of a rule. |
| `rule.embeddings.sync` | primitive | — | `sync_rule_embeddings` | Batch computes and stores text-embedding-004 vector embeddings for all active tenant rules. |
| `rule.patch` | primitive | — | `patch_rule` | Updates the YARA-L logic of an existing detection rule. |
| `rule.retrohunt.run` | primitive | — | `run_retrohunt` | Runs a custom rule's current version over a past window (last N hours, or start and end) to test it against history. Waits up to wait_s (default 120, at most 600) and, when done, counts the rule version's detections in the window and how many the retrohunt created. On a rule with alerting on, retrohunt detections can raise alerts and SOAR cases (warned). Curated rules cannot be retrohunted. |
| `content_hub.rule.get` | query | `bounded` | `get_content_hub_rule` | Gets a curated rule (ur_...) as Content Hub publishes it: title, rule set, precision, severity, MITRE tactics and techniques, update time, and its YARA-L when the logic is visible (about 98% of rules; the rest are ruleTextHidden). |
| `detection.coverage.get` | query | `single` | `get_rule_coverage` | Reads a rule coverage evaluation operation and returns its matches when done. |
| `detection.rules.generate` | query | `bounded` | `generate_rules` | Generates YARA-L rule drafts for one Threat Detection Opportunity and compiles each with rule verification. Nothing is created in the tenant. |
| `detection.synthetic_events.generate` | query | `bounded` | `generate_synthetic_events` | Generates synthetic raw logs and UDM events that simulate one Threat Detection Opportunity. Generation only; nothing is ingested. |
| `detection.tdo.generate` | query | `bounded` | `generate_threat_detection_opportunity` | Turns curated threat text into Threat Detection Opportunities (MITRE mapping, procedures, observables, log types), flagging log types the tenant has not ingested recently. Generation only; refuses oversized input by default. |
| `rule.case_environments` | query | `bounded` | `get_rule_case_environments` | Counts distinct SOAR cases per (detection rule_id, case.environment) over a lookback window in one dashboard query. |
| `rule.decay.telemetry` | query | `bounded` | `get_rule_detection_counts` | Queries 90-day detection count aggregations using authoritative native detection schema. |
| `rule.deployment.get` | query | `single` | `get_rule_deployment` | Retrieves deployment, frequency, and alerting status of a rule. |
| `rule.deployment.list` | query | `bounded` | `list_rule_deployments` | Lists deployment, frequency, and alerting status for all detection rules. |
| `rule.detection_series` | query | `bounded` | `get_rule_detection_series` | Per-rule detection counts bucketed by hour or day (UTC) over a lookback window, in one dashboard query. |
| `rule.detections.list` | query | `bounded` | `list_rule_detections` | Lists detection records of one custom rule (latest, a specific version or all versions) with time window, time basis and alert-state filters: detection fields, outcomes, risk score, MITRE labels and UI link. UDM event references are opt-in. Curated rules are not served. |
| `rule.errors` | query | `unbounded` | `list_rule_errors` | Lists runtime and execution errors across detection rules. |
| `rule.get` | query | `single` | `get_rule` | Retrieves full details and YARA-L logic of a detection rule. |
| `rule.list` | query | `unbounded` | `list_rules` | Lists custom YARA-L detection rules in Chronicle SIEM. |
| `rule.retrohunt.get` | query | `single` | `get_retrohunt` | Gets a retrohunt's state (RUNNING, DONE, CANCELLED, FAILED), progress, windows and pinned rule version; when done, counts the version's detections in the window and those the retrohunt created. |
| `rule.retrohunt.list` | query | `bounded` | `list_retrohunts` | Lists a custom rule's retrohunts with state, progress, searched window, run time and rule version. |
| `rule.revisions` | query | `unbounded` | `list_rule_revisions` | Lists historical revisions and version history of a detection rule. |
| `rule.similarity.search` | query | `bounded` | `find_similar_rules` | Finds semantically similar detection rules using 768-d text-embedding-004 vectors and cosine similarity. |
| `rule.verify` | query | `bounded` | `verify_rule_text` | Validates YARA-L 2.0 rule syntax against the Chronicle compiler. |

### search  (7: workflow=3, query=4)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `search.from_entity` | workflow | — | `search_from_entity` | Translates high-level entity artifacts into canonical UDM query expressions. |
| `search.refine` | workflow | — | `refine_search` | Refines existing queries by applying structured inclusion/exclusion filters on UDM paths. |
| `search.udm` | workflow | — | `search_udm` | Validates, initiates, incrementally streams, and manages lifecycle of UDM search queries. |
| `search.udm.aggregate` | query | `bounded` | `aggregate_udm` | Counts UDM events grouped by 0-2 allow-listed fields and an optional hour/day bucket in one synchronous dashboard SQL query; restricted, injection-safe filter grammar; lookback <= 168 h, limit <= 2000 rows with truncation flag. |
| `search.udm.field_values` | query | `bounded` | `find_udm_field_values` | Finds UDM field paths whose recent values match a text fragment (:findUdmFieldValues), for query autocomplete. |
| `search.udm.stats` | query | `unbounded` | `search_udm_stats` | Validates, initiates, streams, and aggregates UDM statistics, match/outcome metrics, and multi-field grouping operations via LRO. |
| `search.udm.translate` | query | `single` | `translate_udm_query` | Translates natural-language text into a UDM search query and optional time range (:translateUdmQuery). Does not run the query. |

### siem_settings  (7: workflow=1, query=6)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `tenant.posture.audit` | workflow | — | `audit_tenant_posture` | Audits tenant configuration posture across root instance, Gemini AI triage, UEBA risk scoring, pipelines, SOAR global settings, and SOC topography. |
| `pipeline.get` | query | `single` | `get_log_processing_pipeline` | Retrieves full transform statements and stream bindings for a Data Processing Pipeline. |
| `pipeline.search` | query | `unbounded` | `search_log_processing_pipelines` | Discovers and lists Data Processing Pipelines with parser transforms and Bindplane SaaS links. |
| `siem.agent_settings.get` | query | `single` | `get_agent_settings` | Retrieves tenant configuration for automated triage, investigation filters, delays, and quotas. |
| `siem.managed_domains.get` | query | `single` | `get_managed_domain_settings` | Retrieves approved email domains for report deliveries and alerts. |
| `siem.risk_config.get` | query | `single` | `get_entity_risk_config` | Retrieves UEBA entity risk scoring defaults, detection/alert scores, and weighting coefficients. |
| `siem.tenant.get` | query | `single` | `get_tenant_instance` | Retrieves the root tenant instance record: state, URLs and feature flags (it does not include identity providers; see identity.iam.bindings). |

### soar_settings  (31: query=31)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `identity.caller` | query | `single` | `get_caller_identity` | Resolves the caller (the verified Application Default Credentials email) or a given email or GUID to its SOAR user: SOAR user GUID (what case assignment and threat hunts expect), full name, SOC roles and environment access. Use it for 'assign to me' and 'my cases'. |
| `soar.company.get` | query | `single` | `get_company_settings` | Retrieves tenant branding, report customizations, and system email settings. |
| `soar.custom_list.get` | query | `single` | `get_soar_custom_list` | Retrieves complete configuration for a single SOAR custom list record. |
| `soar.custom_list.search` | query | `unbounded` | `search_soar_custom_lists` | Discovers and filters SOAR custom key-value style retention lists by query, category, and environment. |
| `soar.data_retention.get` | query | `single` | `get_data_retention_settings` | Retrieves SOAR data retention configuration and per-environment policy settings. |
| `soar.domain.get` | query | `single` | `get_soar_domain` | Retrieves complete configuration for a single approved customer domain. |
| `soar.domain.search` | query | `unbounded` | `search_soar_domains` | Discovers and filters customer-approved domain names and environment mappings. |
| `soar.email_settings.get` | query | `single` | `get_email_settings` | Retrieves composite email transport configuration combining custom SMTP and Google defaults. |
| `soar.email_template.get` | query | `single` | `get_email_template` | Retrieves complete email template definition including markup and body content. |
| `soar.email_template.search` | query | `unbounded` | `search_email_templates` | Discovers and filters plain text and HTML email templates used in SOAR playbooks. |
| `soar.entities_blocklist.get` | query | `single` | `get_entities_blocklist` | Retrieves complete configuration for a single entity blocklist entry. |
| `soar.entities_blocklist.search` | query | `unbounded` | `search_entities_blocklists` | Discovers and filters entity extraction noise-reduction blocklists. |
| `soar.environment.get` | query | `single` | `get_environment` | Retrieves deep configuration details of a single multi-tenancy environment. |
| `soar.environment.search` | query | `unbounded` | `search_environments` | Discovers and filters multi-tenancy environment boundaries within the SOAR tenant. |
| `soar.environment_group.search` | query | `unbounded` | `search_environment_groups` | Discovers and lists logical groupings of multi-tenancy environments. |
| `soar.ingestion_connector.get` | query | `single` | `get_soar_ingestion_connector` | Retrieves complete configuration for a single SOAR ingestion connector instance. |
| `soar.ingestion_connector.search` | query | `unbounded` | `search_soar_ingestion_connectors` | Discovers and filters configured SOAR ingestion connector instances across integrations. |
| `soar.network.get` | query | `single` | `get_soar_network` | Retrieves complete configuration for a single customer-defined CIDR network. |
| `soar.network.search` | query | `unbounded` | `search_soar_networks` | Discovers and filters customer-defined CIDR network address ranges and environment mappings. |
| `soar.remote_agent.get` | query | `single` | `get_remote_agent` | Retrieves deep configuration of a remote agent including certificates and installer links. |
| `soar.remote_agent.search` | query | `unbounded` | `search_remote_agents` | Discovers and filters remote execution agents, bindings, and active health states. |
| `soar.request_template.get` | query | `single` | `get_request_template` | Retrieves complete form field definitions and options for a single request template. |
| `soar.request_template.search` | query | `unbounded` | `search_request_templates` | Discovers and filters SOAR manual case request form templates. |
| `soar.sla_definition.get` | query | `single` | `get_sla_definition` | Retrieves complete SLA parameters for a single SLA rule. |
| `soar.sla_definition.search` | query | `unbounded` | `search_sla_definitions` | Discovers and filters Service Level Agreement definitions across stages and priorities. |
| `soar.soc_role.list` | query | `bounded` | `list_soc_roles` | Lists configured SOC roles and workflow assignment access hierarchy. |
| `soar.support_settings.get` | query | `single` | `get_support_settings` | Retrieves Google Support access delegation parameters including roles, environments, and expiry. |
| `soar.user.get` | query | `single` | `get_soar_user` | Retrieves deep profile details of a single SOAR user including roles, permission groups, and environment access. |
| `soar.user.search` | query | `unbounded` | `search_soar_users` | Discovers and filters SOAR users and external identity profiles. |
| `soar.webhook.get` | query | `single` | `get_soar_webhook` | Retrieves complete configuration and schema mapping for a single SOAR event ingestion webhook. |
| `soar.webhook.search` | query | `unbounded` | `search_soar_webhooks` | Discovers and filters configured SOAR event ingestion webhooks. |

### tenant_profiling  (4: workflow=4)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `tenant.profile.generate` | workflow | — | `generate_tenant_telemetry_profile` | Executes deep tenant cartography across graph, identity, and volume to synthesize an attested tenant telemetry profile. |
| `tenant.profile.graph_lineage` | workflow | — | `get_entity_graph_lineage` | Executes native GoogleSQL pipe aggregation against live graph table to map entity resolution provenance and longevity. |
| `tenant.profile.identity_fidelity` | workflow | — | `get_identity_fidelity` | Executes native GoogleSQL pipe aggregation against live events to measure distinct user identity density per log type. |
| `tenant.profile.volume_pareto` | workflow | — | `get_log_source_volume_pareto` | Executes native GoogleSQL pipe aggregation against live events to rank log sources by raw ingestion volume. |

### threat_intelligence  (16: workflow=4, primitive=1, query=11)

| capability_id | kind | cardinality | mcp_tool (proposed) | description |
| :--- | :--- | :--- | :--- | :--- |
| `mitre.analyze_coverage` | workflow | — | `analyze_mitre_coverage` | Evaluates cached detection rules and live ingestion telemetry against MITRE ATT&CK matrix and threat profiles to determine coverage score and gaps. |
| `mitre.generate_report` | workflow | — | `generate_mitre_report` | Generates an executive Markdown report and tactical gap analysis for MITRE ATT&CK posture. |
| `ti.collection.coverage` | workflow | — | `get_threat_collection_coverage` | Lists the curated detection rules that cover a GTI campaign or report, with each rule's title, severity, MITRE tactics and techniques. |
| `ti.emerging_threats.assess` | workflow | — | `assess_emerging_threats` | Which Emerging Threats apply to this tenant: collections with tenant IOC matches (ranked by last sighting) plus collections created in the last N days that target the given industries or regions, each with IOC matches, affected entities (UEBA risk), existing cases, covering curated rules, an SDK-defined verdict (ACT_NOW, INVESTIGATE, GAP, COVERED, MONITOR) with a one-line reason, and suggested next steps. |
| `ti.threat_hunt.run` | primitive | — | `run_threat_hunt` | Starts a Gemini threat hunt for a campaign (alias or GTI ID), threat actor, malware, MITRE technique or tool over a time window, in a SOAR environment (default 'Default Environment') as a SOAR user (default the caller). Creates a SOAR case at once; the hunt runs 1-2 hours. Returns the operation and case; poll ti.threat_hunt.get. |
| `mitre.get_technique_rules` | query | `bounded` | `get_technique_rules` | Retrieves all custom and curated detection rules mapped to a specific MITRE ATT&CK technique ID. |
| `mitre.list_threat_profiles` | query | `bounded` | `list_mitre_threat_profiles` | Lists available threat profiles with baseline technique counts and high-risk weight mappings. |
| `ti.association.get` | query | `single` | `get_ioc_association` | Gets a Google Threat Intelligence threat actor or malware family profile by association ID (for example threat-actor--<uuid>). |
| `ti.collection.get` | query | `single` | `get_threat_collection` | Gets one GTI campaign, report or operation by GTI ID, alias (for example CAMP.26.273) or resource name; executive summary by default, full report content on request. |
| `ti.collections.filters` | query | `bounded` | `list_threat_collection_filters` | Lists the Emerging Threats filters (targeted industries and regions, source regions, threat actors, malware, tools, object types) and their valid values. |
| `ti.collections.list` | query | `bounded` | `list_threat_collections` | Lists GTI campaigns, reports and operations (Emerging Threats) with typed filters validated against the tenant's filter set (types, industries, regions, source regions, actors, malware, tools, free text, tenant IOC matches) and an optional created-within-days window; newest created first, all types unless filtered; bounded by max_results. |
| `ti.collections.related` | query | `bounded` | `list_related_threat_collections` | Lists GTI campaigns or reports related to an IOC, a threat actor or malware family, or another collection. |
| `ti.collections.tenant_impact` | query | `bounded` | `get_threat_collection_tenant_impact` | For GTI collections, the number of IOC matches in this tenant and, for matched collections, the affected assets and users with UEBA risk score, detections and the matched IOCs. |
| `ti.ioc.get` | query | `single` | `get_ioc` | Gets one Google Threat Intelligence IOC by resource ID (for example GTI~IOC_TYPE_FILE_HASH_MD5~<hash>), with its associations. |
| `ti.iocs.find` | query | `bounded` | `find_iocs` | Bulk lookup of up to 1000 hashes (MD5, SHA1, SHA256), IP addresses and domains against Google Threat Intelligence IOCs; results matched by value, with not-found and unsupported values listed. |
| `ti.threat_hunt.get` | query | `single` | `get_threat_hunt` | Gets a threat hunt's state (RUNNING, SUCCEEDED, FAILED), its SOAR case and the case's alert count; a finished hunt with no alerts is reported as 'no findings'. |
