# Tasks and runbooks

Step-by-step procedures for agents and analysts, built on SDK capabilities, with the limits verified on a live tenant.

## Detection engineer

- [Audit MITRE ATT&CK coverage and gaps](detection_engineer/audit_mitre_coverage.md): Score the tenant's custom and curated rules against a MITRE ATT&CK threat profile, confirm that covering rules are actually enabled, and route visibility gaps,...
- [Audit SOAR playbook resilience and decay](detection_engineer/audit_soar_playbook_decay.md): Score SOAR playbooks and blocks for static resilience (15 rules, 100 points) and 30-day run failures with playbook.decay_audit, and route the findings to the playbook...
- [Retrohunt curated rules through disabled custom copies](detection_engineer/retrohunt_curated_rules.md): Search history with a curated rule, which the API cannot retrohunt, by copying its Content Hub logic into a disabled, non-alerting custom rule (outcome section pruned...
- [Review detection rule health and curated deployment posture](detection_engineer/review_rule_health.md): Find custom rules that are paused, throttled, erroring or slow with rule.audit_health, fix them with approval and test with a retrohunt, and check the curated rule...

## Ingestion specialist

- [Audit feed health and ingestion delay](ingestion_specialist/audit_feed_health.md): Find feeds that are failing, silent or delayed, separate real problems from disabled feeds and replayed data, and hand failures to the feed owner with evidence.
- [Check SecOps ingestion before and after a Bindplane rollout](ingestion_specialist/manage_bindplane_rollout.md): Take a SecOps-side baseline before a Bindplane configuration rollout, compare after it, and tell the rollout owner whether to continue or pause.
- [Search raw logs and diagnose unparsed telemetry](ingestion_specialist/search_raw_logs.md): Find raw or unparsed logs for a source, validate the raw log query first, and work out why the parser drops them.

## Platform engineer

- [Audit SecOps IAM access and Data RBAC assignments](platform_engineer/audit_identity_access.md): Review who holds SecOps admin and data access on the project - predefined and custom roles, workforce pool principals, Data RBAC scopes and SOAR environment bindings...
- [Audit tenant configuration posture and drift](platform_engineer/audit_tenant_configuration_posture.md): Snapshot the tenant's SIEM and SOAR configuration with tenant.posture.audit, compare it with the last approved baseline, and escalate security-relevant drift such as...
- [Check UDM search performance and errors with a canary probe](platform_engineer/check_udm_search_performance.md): Measure whether UDM search works and how long it takes by running a small fixed search, since the SDK has no tenant-wide search latency or failure-rate telemetry.
- [Monitor Chronicle ingestion and API health in Cloud Monitoring and Cloud Logging](platform_engineer/monitor_chronicle_gcp_telemetry.md): Check Chronicle ingestion volume per log type, parser outcomes and SecOps API error rates in Cloud Monitoring, then look for matching errors in Cloud Logging.

## SOC manager

- [Produce the weekly SOC report and export the metrics](soc_manager/weekly_soc_report.md): Report last calendar week's MTTx KPIs against the week before, with outcomes, noisy rules, SLA and workload, and export one row per week and priority to CSV or data...

## Threat intelligence analyst

- [Review emerging threats daily and route them to triage, hunting and detection](ti_analyst/daily_emerging_threats_review.md): Each morning, find which emerging threats touch the tenant, separate new from ongoing, group matches by entity, recommend hunt windows from the tenant's own...

## Tier 1 analyst

- [Triage open Critical and High cases](tier1_analyst/triage_high_priority_cases.md): Work the queue of open Critical and High cases - triage each with the SDK's verdict and the Gemini investigation, close benign ones with a validated reason and root...
