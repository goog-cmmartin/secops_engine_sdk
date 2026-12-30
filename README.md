# Google SecOps Workflow Engine & SDK

A high-performance, verifiable Python SDK and Workflow Engine for **Google Security Operations (SIEM & SOAR)**, strictly modeled against live Google SecOps APIs with zero mock data.

---

## 🚀 Key Features & Capabilities

* **SIEM Core & Ingestion:**
  * Real-time async UDM search with streaming pagination, cancellation, and local refinement filters.
  * Deep event investigation, base64 raw log extraction, and dot-notation field flattening.
  * Ingestion Log Types, Feeds, Log Processing Pipelines, and Parser discovery.
* **Detection & Content Hub:**
  * Rule management, YARA-L compiler validation, detection queries, and live rule errors.
  * Curated Detections catalog (MITRE ATT&CK filtering, broad/precise deployment profiles, metric counts).
  * Detection Tuning & Findings Refinements (noise analytics, multi-dimensional entity cardinality profiling, SOAR case history cross-referencing, exclusion formulation, and dry-run simulation).
  * Content Packs & Marketplace Integrations (catalog search, installation state, update management).
* **SOAR & Case Workspace:**
  * Case search, deep composite workspace loading, alert grouping, dynamic parameters, tags, stages, and SLA tracking.
  * Playbook search, visual graph inspection, step parameters, and execution lifecycle.
  * Scheduled Ingestion Connectors & HTTPS Event Ingestion Webhooks with JSON schema mapping.
  * Multi-tenancy Environments, Remote Agent execution workers, and Email/Support settings.
* **Client Interfaces & Integration:**
  * **CLI (`clients.cli.secops`)**: Feature-complete terminal CLI with rich tabular formatting, streaming output, and provenance tracking (including `secops detection baseline|cardinality|cases|test-refinement|tune`).
  * **Autonomous ADK 2 Agent Fleet (`agents/`)**: 22 specialized AI agents governed by Gas Town human-in-the-loop (HITL) proposal reviews, evidence stores, and real-time streaming chat across `#general`, `#detections`, `#ingestion`, `#identity`, `#briefings`, and `#infrastructure`:
    * `@secops-dispatcher`: Orchestrator and task delegator.
    * `@cloud-status-agent`: Upstream Google Cloud & Google SecOps status incident auditor, regional disruption monitor, and telemetry correlation specialist.
    * `@mitre-attack-agent`: MITRE ATT&CK Enterprise Matrix (v18.1) cartographer, contextual coverage scorer, and strategic gap analyst.
    * `@soc-briefing-agent`: Deterministic SOC shift briefing synthesizer and institutional posture tracker.
    * `@tenant-cartographer`: Tenant telemetry cartographer and UDM identity fidelity density profiler.
    * `@rule-troubleshooter`: Detection latency, timeout, and execution auditor.
    * `@yaral-optimizer`: High-performance YARAL refactoring engineer.
    * `@logjammer-agent`: Ingestion burst and quota anomaly investigator.
    * `@identity-governor`: IAM, RBAC, and access privilege compliance auditor.
    * `@detection-decay-agent`: Detection health, DPS decay scoring, and rule lifecycle manager.
    * `@detection-tuning-agent`: False positive noise suppression and multi-factor exclusion synthesizer.
    * `@feed-agent` (`@ingestion-doctor`): Feed transport latency, silent push stop, and Health Hub pipeline auditor.
    * `@parser-doctor` (`@cbn-optimizer`): CBN syntax validator, version drift detector, and unparsed log diagnostic engineer.
    * `@log-cost-agent`: Multi-tier FinOps pricing analysis and telemetry volume bloat optimizer.
    * `@raw-log-agent`: Unparsed log discovery, product source volume profiling, and raw payload investigator.
    * `@namespace-label-agent`: Ingestion label consistency, UDM namespace hygiene, and Data RBAC alignment auditor.
    * `@gcp-telemetry-agent`: Google Cloud Logging & Cloud Monitoring pipeline telemetry and ingestion diagnostics specialist.
    * `@tenant-posture-agent`: Tenant configuration baseline snapshots, drift fingerprinting, and governance auditor.
    * `@playbook-decay-agent`: SOAR playbook inventory, 100-point static resilience scoring, and 30-day execution decay specialist.
    * `@timestamp-integrity-agent`: Ingestion latency hygiene and NTP clock skew / timestamp drift specialist.
    * `@rule-conflict-agent`: Semantic rule overlap, contradiction, and redundancy (COS) auditor.
    * `@sql-analyst`: Natural language to GoogleSQL / Pipe Syntax security analytics specialist.
  * **Web console (`secops_engine_sdk/clients/web/`, `secops-web`)**: FastAPI console over the shared agent runtime (`agents/runtime`: scheduled patrols, chat dispatch, issue lifecycle) with the human approval flow for agent proposals. The same runtime runs headless with `secops fleet run`, and `secops proposals` makes the same approval decisions from the CLI.
  * **Universal Capability Registry (`engine.facade`)**: Modular registered capabilities for direct Python SDK and AI agent integration.
  * **Agent-Safe Metadata**: each capability is classified by `kind`, `domain`, and result-set `cardinality`; collection-returning (`unbounded`) queries carry a `require_filter_for_unbounded_query` policy so MCP tools and autonomous agents cannot enumerate an entire tenant unfiltered.

---

## 📁 Repository Structure

```
.
├── AGENTS.md                 # Mandatory operational & architectural invariants
├── README.md                 # Project overview and quickstart guide
├── pyproject.toml            # Packaging, extras, ruff/mypy/bandit config
├── ruff-baseline.toml        # Shrink-only baseline for the newer lint rules
├── .env.example              # Environment variables template
├── secops_engine_sdk/        # The installable package (everything ships from here)
│   ├── __init__.py           # Lazy exports: SecOpsEngine, GoogleSecOpsAdapter, load_config, ...
│   ├── state.py              # Local runtime state root (SECOPS_STATE_ROOT, default ~/.secops/state)
│   ├── _resources.py         # importlib.resources helper for packaged data
│   ├── adapters/             # Google SecOps REST API: _transport.py core + areas/ mixins
│   ├── engine/               # facade/ (per-area mixins), domain/, registry, taxonomy, config, workflows/
│   ├── agents/               # core/ (proposals, queue, ledger), runtime/ (SecOpsRuntime, chat),
│   │                         #   tools/ (agent tool code), manifests/, generated/ (wiring)
│   ├── clients/              # cli/ (secops, commands/) and web/ (server.py, auth.py, routes/ over SecOpsRuntime)
│   ├── runbooks/             # Incident response and operations runbooks
│   ├── knowledge/            # OKF knowledge base used by agents and the knowledge graph
│   └── schemas/              # SecOps proto schemas used for query validation
├── docs/                     # Documentation (CAPABILITIES.md is generated); archive/ is not maintained
├── specs/                    # Declarative YAML workflow contracts
├── discovery/                # Observed network traces & live API notes
├── scripts/                  # CI gates, generators, knowledge tooling
└── tests/                    # Offline suite (CI) and live tests (marked `live`)
```

---

## 🛠️ Quickstart & Usage

### 1. Prerequisites
* Python 3.10+
* Google Cloud CLI (`gcloud`) with credentials configured for your Google SecOps project:
  ```bash
  gcloud auth application-default login
  ```

### 2. Installation & Configuration
```bash
# Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install the SDK (provides the `secops` and `secops-web` commands)
pip install -e .

# (Optional) Web console and agent fleet
pip install -e ".[web,agents]"

# Configure tenant parameters
cp .env.example .env
# Edit .env with your GCP project ID and SecOps customer ID:
# GCP_PROJECT_ID=your-project-id
# SECOPS_CUSTOMER_ID=your-customer-uuid
# SECOPS_PROJECT_NUMBER=your-project-number
# SECOPS_REGION=us
```

> **Multi-Tenant Configuration:** If you maintain multiple tenant configuration files (e.g., `thatsiemguy.conf`, `thatsiemguy-europe.conf`), you can activate a default tenant by copying it to `.env`:
> ```bash
> cp thatsiemguy.conf .env
> ```
> To run a one-off command against an alternate tenant without modifying `.env` (`os.environ` takes precedence over `.env`):
> ```bash
> env $(grep -v '^#' thatsiemguy-europe.conf | xargs) secops siem tenant
> ```

### Local state

Runtime state (local work queue, evidence store, knowledge store, web chat history) lives under
one directory outside the checkout: `SECOPS_STATE_ROOT`, default `~/.secops/state`. The SOC
ledger (issues and proposals) stays at `SECOPS_LEDGER_ROOT`, default `~/.secops/ledger`. Both
must be set in the process environment, not in `.env`.

> Upgrading from 0.2.x: state used to be written to `.state/` and `.chat/` in the working
> directory. To keep it, move `.state/work_queue`, `.state/evidence_fabric` and
> `.state/knowledge` to `~/.secops/state/`, and `.chat` to `~/.secops/state/chat`.

### Authentication

Token acquisition is centralized in `secops_engine_sdk/engine/auth.py` (`CredentialProvider`) and
resolves credentials via a prioritized chain, controllable with `SECOPS_AUTH_MODE`:

1. **Static override** — `SECOPS_AUTH_TOKEN` (or an injected token). No I/O or
   refresh; intended for CI and constrained runners.
2. **Library ADC** — `google-auth` Application Default Credentials, scoped to
   `cloud-platform` and auto-refreshed. The enterprise default.
3. **gcloud subprocess** — `gcloud auth application-default print-access-token`,
   used when `google-auth` is unavailable.

> Note: the fallback uses the **application-default** credential store, which
> carries the `cloud-platform` scope. The bare `gcloud auth print-access-token`
> command emits an unscoped user token that the SecOps API rejects with HTTP 401.

Set `SECOPS_AUTH_MODE` to `auto` (default), `adc`, `gcloud`, or `static` to pin a
specific strategy.

### 3. Python SDK Usage
```python
from secops_engine_sdk import SecOpsEngine

# Automatically resolves configuration from .env or environment variables
engine = SecOpsEngine()

# Search UDM Events
session = engine.search_udm(
    query='metadata.event_type = "PROCESS_UNCATEGORIZED"',  # UDM string literals use double quotes
    limit=20,
)
session.raise_for_failure()  # or check session.succeeded / session.error
for event in session.events:
    print(event.event_type, event.timestamp)

# List the 10 newest open SOAR cases
batch = engine.list_cases(status="OPENED", page_size=10)
for case in batch.cases:
    print(case.case_id, case.display_name, case.priority)
```

#### Notes for SDK and agent callers
- **A failed search is not an empty search.** `search_udm()` and `search_udm_stats()` return a
  session instead of raising. If the server rejects the query (for example single-quoted string
  literals; UDM uses double quotes), the session has `lifecycle == FAILED`, zero events and the
  reason in `error`. Check `session.succeeded` (or call `session.raise_for_failure()`) before
  reading zero events as "no matching telemetry". Agent tools built from the registry return an
  explicit `status: FAILED` result with the error instead of an empty event list.
- **Misspelled arguments raise.** `search_udm()` no longer accepts arbitrary keywords, so a typo
  such as `look_back_hours=` raises `TypeError` instead of silently using the default.
- **Bound case listings.** `list_cases(page_size=10)` returns at most one page (10 cases);
  `list_cases(max_results=10)` fetches up to 10; with neither, up to 1,000 cases are fetched.
  Set both to page through a large listing with smaller requests.

### 4. Running the CLI
```bash
# Check active tenant instance metadata
secops siem tenant

# Search UDM Events
secops search -q 'metadata.event_type = "PROCESS_UNCATEGORIZED"' --limit 20

# List or Search SOAR Cases
secops case list --limit 10

# List or Search Playbooks
secops playbook list

# Search Ingestion Connectors & Webhooks
secops soar-ingestion-connectors
secops soar-webhooks
```

### 5. Running the web console
```bash
# Binds to loopback by default; a non-loopback bind requires SECOPS_WEB_API_TOKEN in the environment.
secops-web
```

> The desktop (PySide6) and terminal (Textual) clients were retired. The CLI and the web console
> are the supported front ends.

### 6. Running the fleet headless and deciding proposals from the CLI
```bash
# Run the agent fleet without the web console (systemd, container); stops on SIGINT/SIGTERM.
secops fleet run                 # or: secops fleet run --duration 3600

# Review and decide change proposals with the same checks as the web console.
secops proposals list --status OPEN
secops proposals show <proposal-id>            # prints the content SHA-256
secops proposals approve <proposal-id> --sha256 <digest> [--note "..."]
secops proposals reject <proposal-id> --reason "..."
secops proposals mark-applied <proposal-id> --note "..."   # manual-apply proposals
secops proposals abandon <proposal-id> --reason "..."
```

Write commands record an operator identity, resolved in this order: `--operator`, then
`SECOPS_OPERATOR_ID`, then the email of your Application Default Credentials verified by Google
(`gcloud auth application-default login`; service-account ADC works too). There is no default
identity, and agent handles (`@name`) are refused. Exit codes: 0 ok, 2 usage or missing identity
or digest, 3 approval policy refused, 4 stale target or state conflict, 1 other errors.

---

## 🧪 Testing & Verification

Run the offline suite (what CI runs; live tests are deselected):
```bash
pytest -m "not live"
```

Run the live tests against a tenant (read-only unless `SECOPS_ALLOW_LIVE_WRITES=1`):
```bash
SECOPS_LIVE_TESTS=1 pytest -m live
```

Lint, type and security checks (also in CI):
```bash
ruff check . && python scripts/ruff_baseline.py --check
mypy
bandit -q -c pyproject.toml -r secops_engine_sdk -ll
```

Run the repository invariant gates (anti-mock, tenant-ID scrub, layer boundaries, generated-file freshness):
```bash
python scripts/ci_checks.py
```

---

## 🔒 Security & Governance

This project adheres to the strict operational invariants defined in [AGENTS.md](AGENTS.md):
* **Live Provenance:** All production data originates from live Google SecOps endpoints. Zero synthetic, dummy, or fabricated data is permitted in production code paths.
* **Error Visibility:** API errors, authentication failures, and rate limits propagate explicitly without silent fallbacks.
* **Secrets Protection:** No API keys, passwords, or credentials are hardcoded or tracked in Git.

---

## 📋 Protocol Buffer Schemas

This SDK includes the official **Google SecOps Proto Schemas** as a Git submodule. These protos define the Chronicle data model and are used for query validation.

**Key Distinctions:**
- **UDM Search** supports: `udm`, `case`, `detection` (collections), `graph` tables
- **Dashboard Query** supports: All proto schemas (full Chronicle data model)

See [`docs/proto-schemas.md`](docs/proto-schemas.md) for:
- Complete proto reference table
- UDM Search vs Dashboard Query differences
- Query validation examples
- Schema update instructions

**Quickstart:**
```bash
# Initialize proto schemas submodule (for fresh clones)
git submodule update --init protos/secops_protos

# Validate dashboard queries against proto schemas (requires `rich`, included in the dev extra)
python3 examples/dashboard_query_proto_demo.py all
```
