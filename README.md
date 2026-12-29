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
  * **Native Desktop GUI (`clients.desktop`)**: Qt / PySide6 desktop application with virtualized table models, faceted search, and async background workers.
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
  * **TUI (`clients/tui/`, `run_tui.py`)**: Textual-based two-pane terminal UI for case triage with responsive threading, offline demo mode, and clean domain/presentation separation.
  * **Universal Capability Registry (`engine.facade`)**: Modular registered capabilities for direct Python SDK and AI agent integration.
  * **Agent-Safe Metadata**: each capability is classified by `kind`, `domain`, and result-set `cardinality`; collection-returning (`unbounded`) queries carry a `require_filter_for_unbounded_query` policy so MCP tools and autonomous agents cannot enumerate an entire tenant unfiltered.

---

## 📁 Repository Structure

```
.
├── AGENTS.md                 # Mandatory operational & architectural invariants
├── README.md                 # Project overview and quickstart guide
├── requirements.txt          # Python dependencies
├── .env.example              # Environment variables template
├── .gitignore                # Git exclusion rules
├── adapters/                 # Google SecOps REST API transport layer
│   └── google_secops.py      # Authenticated HTTP adapter & endpoint definitions
├── agents/                   # Autonomous ADK 2 AI Agent Fleet & Gas Town HITL governance
│   ├── manifests/            # Declarative agent YAML manifests (@feed-agent, @parser-doctor, ...)
│   ├── generated/            # Typed ADK 2 agent classes with tool bindings and chat dispatch
│   └── core/                 # Gas Town proposal manager, evidence fabric store, and base agent
├── engine/                   # Workflow runtime, domain models, config, and facade
│   ├── config.py             # Centralized tenant configuration loader
│   ├── domain.py             # Strongly-typed domain models & universal batch protocol
│   ├── facade.py             # SecOpsEngine unified entrypoint & lazy workflow loader
│   ├── parsing.py            # Centralized timestamp, status, and priority parsers
│   ├── registry.py           # Capability registry, taxonomy & agent-safety metadata
│   ├── taxonomy.py           # kind/domain/cardinality derivation & safety policy
│   ├── schema.py             # Canonical UDM schemas & field mappings
│   └── workflows/            # Modular workflow implementations
├── clients/                  # Multi-tier frontends
│   ├── cli/                  # Terminal CLI executable (secops.py)
│   ├── desktop/              # Qt / PySide6 Native Desktop application
│   ├── tui/                  # Textual TUI proof-of-concept
│   │   ├── app.py            # Two-pane Textual App with background workers
│   │   ├── render.py         # Stateless Rich-based rendering (Tables, Panels)
│   │   ├── requirements-tui.txt # TUI-only dependencies (textual, rich)
│   │   └── README.md         # TUI design, threading, and demo mode docs
│   └── web/                  # Real-time WebSocket multi-agent chat interface with generative widgets
├── runbooks/                 # Autonomous incident response, threat hunting & operational runbooks
│   ├── README.md             # Runbook catalog & execution guide
│   ├── incident_response/    # Automated triage and indicator scoping
│   └── operations/           # Tenant settings and data table inventory audits
├── prompts/                  # Version-controlled SecOps AI prompt library & templates
│   ├── README.md             # Prompt catalog architecture and interpolation conventions
│   ├── operations/           # Governance & inventory prompt templates
│   ├── incident_response/    # Triage and forensic prompt templates
│   └── threat_hunting/       # Retrospective UDM hunt templates
├── docs/                     # Documentation & specifications
│   ├── CAPABILITIES.md       # Full registered SDK capability reference
│   ├── CLI_REFERENCE.md      # Exhaustive SecOps CLI commands and argument manual
│   └── WORKFLOW_EXECUTION_GUIDE.md # Live execution guide & real outputs (Case 104982)
├── specs/                    # Declarative YAML workflow contracts
├── schemas/                  # API & domain JSON schemas
├── benchmarks/               # Performance, memory & stress benchmarks
├── discovery/                # Observed network traces & live API notes
└── tests/                    # Automated live acceptance & unit test suites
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

# Install dependencies
pip install -r requirements.txt

# (Optional) Install TUI dependencies
pip install -r clients/tui/requirements-tui.txt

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
> env $(grep -v '^#' thatsiemguy-europe.conf | xargs) python3 -m clients.cli.secops siem tenant
> ```

### Authentication

Token acquisition is centralized in `engine/auth.py` (`CredentialProvider`) and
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
from engine import SecOpsEngine
from adapters.google_secops import GoogleSecOpsAdapter

# Automatically resolves configuration from .env or environment variables
engine = SecOpsEngine()

# Search UDM Events
session = engine.search_udm(
    query="metadata.event_type = 'PROCESS_UNCATEGORIZED'",
    limit=20,
)
for event in session.events:
    print(event.event_type, event.timestamp)

# Search SOAR Cases
cases = engine.search_cases(page_size=10)
for case in cases:
    print(case.case_id, case.title, case.priority)
```

### 4. Running the CLI
```bash
# Check active tenant instance metadata
python3 -m clients.cli.secops siem tenant

# Search UDM Events
python3 -m clients.cli.secops search -q "metadata.event_type = 'PROCESS_UNCATEGORIZED'" --limit 20

# List or Search SOAR Cases
python3 -m clients.cli.secops case list --limit 10

# List or Search Playbooks
python3 -m clients.cli.secops playbook list

# Search Ingestion Connectors & Webhooks
python3 -m clients.cli.secops soar-ingestion-connectors
python3 -m clients.cli.secops soar-webhooks
```

### 5. Running the Native Desktop GUI
```bash
python3 -m clients.desktop.app
```

### 6. Running the TUI (Terminal UI)
```bash
# Live mode (requires configured credentials):
python3 run_tui.py

# Offline demo mode (synthetic data, no API calls):
python3 run_tui.py --demo

# With initial search query:
python3 run_tui.py --query "Priority:HIGH"
```

See [`clients/tui/README.md`](clients/tui/README.md) for design notes, threading architecture, and extension patterns.

---

## 🧪 Testing & Verification

Run the full automated test suite:
```bash
python3 -m unittest discover tests -v
```

Run the anti-mock static audit:
```bash
python3 -c "
import os, sys
BANNED = ['mock', 'Mock', 'MOCK', 'fixture', 'Fixture', 'dummy', 'Dummy', 'fake', 'Fake', 'sampleData', 'sample_data', 'placeholderData', 'placeholder_data', 'testData', 'test_data']
DIRS = ['engine', 'adapters', 'clients']
for d in DIRS:
    for root, _, files in os.walk(d):
        for f in files:
            if f.endswith('.py'):
                p = os.path.join(root, f)
                with open(p, 'r', encoding='utf-8') as fh:
                    for idx, line in enumerate(fh, 1):
                        for b in BANNED:
                            if b in line:
                                print(f'VIOLATION: {p}:{idx}: {line.strip()}')
                                sys.exit(1)
print('PASS: Zero mock violations found.')
"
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

# Validate dashboard queries against proto schemas (requires `rich` from clients/tui/requirements-tui.txt)
python3 examples/dashboard_query_proto_demo.py all
```
