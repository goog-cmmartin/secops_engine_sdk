---
id: feature.siem.feed_management
title: Log feeds
type: feature
platform: secops_siem
sdk_capabilities:
- feed.search
- feed.get
- feed.audit_health
- feed.timestamp_integrity_audit
- feed.get_timestamp_integrity
- feed_schema.list_sources
- feed_schema.list_log_types
- feed.create
- feed.update
- feed.enable
- feed.disable
- feed.delete
- feed.generate_secret
mcp_tools:
- search_feeds
- get_feed
- audit_feed_health
- audit_timestamp_integrity
- get_latest_timestamp_integrity
- list_feed_source_type_schemas
- list_feed_log_type_schemas
- create_feed
- update_feed
- enable_feed
- disable_feed
- delete_feed
- generate_feed_secret
related_concepts:
- concept.ingestion_pipeline_topology
- concept.ingestion_labels_and_namespaces
status: stable
description: SDK coverage of Google SecOps feeds - inventory, health audit, delay audit, feed
  schemas and the guarded write operations.
generated:
  by: jetski/agent
  at: '2027-01-02T06:45:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-feeds
  resource: https://cloud.google.com/chronicle/docs/administration/feed-management
  title: Work with the feeds UI (Google SecOps documentation)
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (feed.*, feed_schema.*)
---

# Log feeds

## 1. Scope
Feeds are SecOps-managed pull or push connections to a source (S3, SQS, GCS, Azure Event Hub,
vendor APIs, HTTPS webhooks, Pub/Sub push). Bindplane collectors, direct Google Cloud
ingestion, API imports and forwarders are not feeds (see `concept.ingestion_pipeline_topology`).
MCP tool names listed above are reserved names; no MCP server ships today.

## 2. Reads

| Capability | What it does |
|---|---|
| `feed.search(query, feed_source_type, log_type, state, limit=50)` | Lists feeds with state, source type and log type |
| `feed.get(identifier_or_title)` | One feed's full configuration, by ID or display name |
| `feed.audit_health()` | Classifies every feed (up to 1000) as HEALTHY, FAILED, IRREGULAR, HIGH_LATENCY, INACTIVE or UNKNOWN from feed state plus Health Hub and Data Health Deep Dive charts |
| `feed.timestamp_integrity_audit(days=7, persist=True)` | Delay and clock skew per log type (`computation.feed_timestamp_skew`); `persist=False` skips the evidence store write |
| `feed.get_timestamp_integrity()` | Last stored timestamp report from the evidence store, or None |
| `feed_schema.list_sources(limit=100)` | Supported feed source types |
| `feed_schema.list_log_types(feed_source_type, limit=100, include_field_schemas=False)` | Log types a source type supports |

Feed states follow the documented `Feed.State` enum: ACTIVE, INACTIVE, RUNNING, SUCCEEDED,
FAILED, STATE_UNSPECIFIED. `feed.audit_health` treats ACTIVE, RUNNING and SUCCEEDED as
collecting, FAILED as failed, INACTIVE as intentionally disabled, anything else as UNKNOWN.

## 3. Writes
All change tenant configuration and need human approval. None is in `agent_writes` for
`persona.ingestion_specialist`, so `build_persona_toolset` leaves them out of that agent's
tools. Results from create, update and delete redact credentials.

| Capability | Guard and behaviour |
|---|---|
| `feed.create` | Settings checked against the feed schema; the feed is ACTIVE immediately |
| `feed.update` | Display name, settings, namespace or labels with a derived update mask; state changes go through enable and disable |
| `feed.enable`, `feed.disable` | No-op when already in the target state |
| `feed.delete` | Needs `confirm=True`; stops ingestion permanently and returns the deleted configuration |
| `feed.generate_secret` | HTTPS push feeds; needs `confirm_rotation=True` because the old secret stops working; the new secret is returned once |

## 4. Observed on gus-sdl
On 2027-01-02: 9 feeds (3 ACTIVE, 1 SUCCEEDED, 5 INACTIVE). `feed.audit_health` found 4
HEALTHY and 5 INACTIVE, with Health Hub and Deep Dive both available and no telemetry errors.
Health Hub marks disabled feeds Critical ("Feed is disabled"); the SDK reports them INACTIVE,
not FAILED.
