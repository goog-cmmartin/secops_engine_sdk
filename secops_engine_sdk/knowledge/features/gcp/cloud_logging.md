---
id: feature.gcp.cloud_logging
title: Cloud Logging queries for SecOps audit and error trails
type: feature
platform: gcp
sdk_capabilities:
- gcp_logging.search
mcp_tools:
- query_gcp_cloud_logging
related_concepts:
- concept.ingestion_pipeline_topology
status: stable
description: Query Google Cloud Logging in the SecOps project for Cloud Audit logs of SecOps
  API calls, SOAR runtime errors and Chronicle ingestion activity logs, with the filter
  syntax pitfalls that the live API rejects.
generated:
  by: jetski/agent
  at: '2027-01-02T06:28:35Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: cloud-logging-query-language
  resource: https://cloud.google.com/logging/docs/view/logging-query-language
  title: Logging query language (Google Cloud documentation)
- id: google-secops-audit-logging
  resource: https://cloud.google.com/chronicle/docs/administration/audit-logging
  title: Google SecOps audit logging (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (gcp_logging.search)
---

# Cloud Logging queries for SecOps audit and error trails

## 1. Purpose
Read Cloud Logging entries in the SecOps Google Cloud project: who called which SecOps API
(Cloud Audit logs), SOAR runtime errors, and Chronicle ingestion activity. Uses Application
Default Credentials, so the caller needs `roles/logging.viewer` (and
`roles/logging.privateLogViewer` for Data Access audit logs) on the project.

## 2. SDK methods
- `gcp_logging.search`: `query_cloud_logging(filter_str, project_ids=None, page_size=50,
  page_token=None, order_by="timestamp desc")`. Calls `POST logging.googleapis.com/v2/entries:list`
  for the engine's project unless `project_ids` is given. Returns `GcpLogQueryResult` with typed
  `GcpLogEntry` items (timestamp, severity, log name, resource type and labels, JSON, text or proto
  payload) and `next_page_token`. `filter_str` is required.
- Helpers on the facade (no separate capability ID):
  - `query_secops_errors(hours=24, component=None, page_size=50)`: `severity >= ERROR` in the
    window, optionally matching a component name.
  - `query_secops_audit_logs(hours=24, human_only=None, page_size=50)`: Cloud Audit logs
    (`logName =~ "cloudaudit.googleapis.com"`). `human_only=True` drops `gserviceaccount.com`
    principals; `False` keeps only them.

## 3. Filter rules (checked live)
- Time bounds must be literal RFC 3339 times: `timestamp >= "2027-01-01T00:00:00Z"`. There is no
  date arithmetic; the helpers compute the literal for you.
- Functions on the right-hand side are rejected. `resource.type = starts_with("chronicle")`
  returns HTTP 400 "Right-hand side functions are currently not supported". Use `:` (substring)
  or `=~` (regex) instead: `resource.type : "chronicle"`.
- Each call returns one page. Page with `next_page_token` and keep `page_size` small: the
  Logging read quota is shared and returns 429 under load (the adapter retries).

## 4. What is in the logs
On gus-sdl on 2027-01-02 (last 24 hours):
- All sampled `severity >= ERROR` entries were SOAR runtime logs: resource type `k8s_container`,
  log `soar-logs`.
- Cloud Audit entries included `chronicle.googleapis.com` calls such as
  `InstanceService.GetInstance` and `ModuleSettingsService.ListModuleSettingsProperties`.
- `resource.type : "chronicle"` matched one ERROR entry on resource
  `chronicle.googleapis.com/LogType`, log `chronicle.googleapis.com/ingestion_activity`.

Forwarder and BindPlane agent logs are not in Cloud Logging unless the operator exports them;
unverified on gus-sdl.
