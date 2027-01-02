---
id: concept.bindplane_telemetry_architecture
title: Bindplane collection architecture for Google SecOps
type: concept
applies_to:
- bindplane
- secops_siem
related_features:
- feature.bindplane.agent_fleet
- feature.siem.feed_management
tags:
- bindplane
- opentelemetry
- collectors
status: stable
description: How Bindplane collectors and Bindplane Server get logs into Google SecOps, what
  replaces the deprecated forwarder, and what the SDK can and cannot see of a Bindplane
  deployment.
generated:
  by: jetski/agent
  at: '2027-01-02T07:30:00Z'
stale_after: '2027-07-01T00:00:00Z'
sources:
- id: google-secops-bindplane
  resource: https://cloud.google.com/chronicle/docs/ingestion/use-bindplane-agent
  title: Deploy the Bindplane agent for collection (Google SecOps documentation)
- id: google-secops-data-processing-pipelines
  resource: https://cloud.google.com/chronicle/docs/ingestion/data-processing-pipeline
  title: Manage data processing pipelines (Google SecOps documentation)
- id: google-secops-forwarder
  resource: https://cloud.google.com/chronicle/docs/install/forwarder-linux
  title: Install and configure the forwarder (deprecation notice)
- id: bindplane-docs
  resource: https://docs.bindplane.com/
  title: Bindplane documentation
- id: sdk-capabilities
  resource: docs/CAPABILITIES.md
  title: SDK capability catalogue (pipeline.search, pipeline.get, forwarder.list)
---

# Bindplane collection architecture for Google SecOps

## 1. Components
Per the Google SecOps documentation:
- **Bindplane collector** (also called the Bindplane agent or BDOT Collector, the Bindplane
  Distribution for OpenTelemetry). Runs on hosts or in the cloud and collects logs such as
  Windows Event Logs, syslog and files.
- **Bindplane Server** (formerly Bindplane OP). Optional console that manages collector
  configurations and rollouts. It runs on-premises or in the Bindplane cloud.
- A collector configuration is a pipeline of **sources** (what to collect), **processors**
  (filter, mask, batch, set log type, namespace and ingestion labels) and a **destination**
  (the Google SecOps instance).

## 2. How data reaches Google SecOps
- The Google SecOps destination can send through the Chronicle API or the legacy Ingestion
  API. The docs mark the Ingestion API deprecated, to be discontinued on July 20, 2027; new
  destinations should use the Chronicle API.
- Bindplane traffic is not a SecOps feed. It arrives as a collector stream, so it does not
  appear in `feed.search`. Health Hub and Cloud Monitoring report it per collector and log
  type.
- The forwarder is deprecated: end of life January 1, 2027, and no ingestion from it after
  April 1, 2027. Bindplane is the documented replacement. The SDK reads forwarders only
  (`forwarder.list`, `forwarder.get`) to attribute existing data.

## 3. Data processing pipelines
Google SecOps data processing pipelines apply transforms to streams inside SecOps and are
managed from a connected Bindplane Server console. The SDK reads them with `pipeline.search`
and `pipeline.get`; each result carries the Bindplane console link (`bindplane_url`, from the
pipeline's `bindplaneURL` metadata) when one is set.

## 4. What the SDK can see
- There is no Bindplane adapter in the SDK, and no Bindplane credentials in the demo
  environment. Agent versions, configurations and rollout status live in Bindplane Server and
  are not reachable from the SDK.
- Collector agent health is visible in Cloud Monitoring: `get_chronicle_agent_metrics` reads
  uptime, memory, CPU, exporter queue size and refused spans per `collector_id`. On gus-sdl on
  2027-01-02, 100 collection agents reported uptime in the last hour.
- Indirect signals the SDK does read: SecOps data processing pipelines (`pipeline.search`),
  ingestion volume per collector and log type in Cloud Monitoring
  (`gcp_monitoring.time_series`, resource labels `collector_id` and `log_type`), per-source
  health and latency in Health Hub (`feed.audit_health` uses it for feeds), and
  event-to-ingestion delay per log type (`feed.timestamp_integrity_audit`).

Live example: on gus-sdl on 2027-01-02, `pipeline.search` returned one pipeline
("crowdstrike", one processor) with a Bindplane link set, and `forwarder.list` returned 2
forwarders, both ACTIVE despite the end-of-life date.

## 5. Rollouts
Bindplane Server rolls configuration changes out to collectors. How its rollouts stage,
pause or roll back is described in the Bindplane documentation and was not verified here.
Treat any canary percentage or automatic-pause behaviour as unverified until checked in the
customer's Bindplane version.
