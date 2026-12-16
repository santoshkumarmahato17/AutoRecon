# AutoRecon

**Release candidate: `1.0.0-rc.1`**

**Offline, scope-governed assessment evidence management, reporting, and local inspection.**

AutoRecon (`1.0.0-rc.1`) is a Python CLI, SQLite repository, reporting engine, and optional loopback web dashboard for managing security assessment evidence **offline**. Rather than performing live network reconnaissance or target probing, AutoRecon enforces explicit authorization and immutable scope revisions over supplied evidence—importing hostname, HTTP, TCP port, and directory observations into a local SQLite database, producing tamper-evident multi-format report bundles, and exposing a strictly read-only local browser UI for review.

---

## Table of Contents

- [What Is AutoRecon?](#what-is-autorecon)
- [Project Objectives](#project-objectives)
- [Architecture & Components](#architecture--components)
- [Tech Stack](#tech-stack)
- [Installation](#installation)
- [Configuration](#configuration)
- [CLI Usage](#cli-usage)
- [Local Assessment Dashboard](#local-assessment-dashboard)
- [Security Boundaries & Limitations](#security-boundaries--limitations)
- [Project Structure](#project-structure)
- [Testing & Verification](#testing--verification)
- [How to Contribute](#how-to-contribute)
- [Documentation](#documentation)

---

## What Is AutoRecon?

In authorized security assessments, operators must establish permission, engagement leads must define and approve exact target boundaries, and reviewers must be able to verify what evidence was collected under which authorization.

AutoRecon solves the **evidence governance, persistence, reporting, and inspection** layer of that workflow:

1. **Scope & Authorization Pinning (`ScopeReview`)** — Scopes are stored as immutable, numbered revisions (`scope_revisions`) with operator UUIDs, approval/expiry windows, domain/IP/CIDR inclusions, exclusions, and approved web origins. Each assessment (`scope_assessments`) is permanently pinned to the exact scope revision active when it opened.
2. **Offline Scope-Checked Evidence Intake** — Operators import externally gathered hostname lists and JSON Lines records for HTTP, TCP port, and directory observations. Every record is validated offline against the assessment's pinned revision, base target, exclusions, and approval window before being committed atomically alongside redacted audit events.
3. **Database Lifecycle & Maintenance (`autorecon db`)** — Supports schema status checks, integrity verification, additive migrations, SQLite snapshot backups, guarded restores, assessment lifecycle transitions, owner-scoped history, and explicit audit retention cleanup.
4. **Reproducible Multi-Format Reporting (`autorecon report`)** — Reads one owner-authorized SQLite snapshot in a single read transaction and generates **JSON, CSV, HTML, and text-native PDF** report bundles accompanied by a SHA-256 digest manifest.
5. **Read-Only Local Dashboard (`dashboard` + `autorecon.dashboard_api`)** — A loopback-only FastAPI backend paired with a React + TypeScript UI for inspecting Overview metrics, accepted Hostnames, HTTP Observations, and retained Audit events—with zero database writes and safe local CSV export.

---

## Project Objectives

AutoRecon is built around six core objectives:

1. **Explicit Scope & Immutable Revisions**
   Make authorization and target boundaries first-class, machine-checked data. Exclusions always take precedence over inclusions, and assessments never silently inherit later scope edits.
2. **Fail-Closed Evidence Governance**
   Validate supplied DNS answers, peer matches, redirects, web origins, port targets, and directory paths offline. Reject missing approvals, expired windows, out-of-scope targets, and malformed records while keeping raw rejected inputs out of audit storage.
3. **Auditability with Redaction**
   Record every allow/deny decision, lifecycle transition, import batch fingerprint, and retention cleanup in UTC with stable reason codes—while omitting raw secrets, URLs with queries/credentials, and raw rejected payloads.
4. **Honest Evidence & Coverage Semantics**
   Preserve real reported outcomes (including HTTP `403`/`503` responses, `unreachable`, and `failed` states) and clearly distinguish `No observation` from reported unreachability—never fabricating findings or coverage percentages.
5. **Reproducible, Portable Reporting**
   Produce consistent JSON, CSV (formula-safe), HTML (escaped), and PDF reports from a single read snapshot, bound by an integrity manifest.
6. **Strict Local Read-Only Inspection**
   Keep the web dashboard strictly on IPv4 loopback (`127.0.0.1`), using SQLite URI `mode=ro`, `PRAGMA query_only=ON`, an authorizer disallowing mutations, local bundled assets (no external CDNs/analytics), and pinned-revision verification on every query and CSV export.

---

## Architecture & Components

### Architecture diagram

```mermaid
flowchart LR
    Operator[Authorized operator] --> CLI[AutoRecon CLI]
    Evidence[Supplied evidence files] --> Import[Offline bounded import]
    CLI --> Scope[Scope and approval policy]
    Import --> Scope
    Scope --> SQLite[(Rollback-journal SQLite)]
    SQLite --> Reports[JSON / CSV / HTML / PDF]
    SQLite -->|mode=ro| API[Loopback FastAPI]
    API --> UI[React dashboard]
    SQLite --> Backup[Verified backup / restore]
```

### Assessment workflow

```mermaid
sequenceDiagram
    participant Operator
    participant CLI
    participant Scope as Pinned scope
    participant DB as SQLite
    participant Dashboard
    Operator->>Scope: Approve and open assessment
    Operator->>CLI: Supply local evidence file
    CLI->>Scope: Recheck target, revision, and approval window
    alt Evidence allowed
        CLI->>DB: Transactional import with audit event
        DB-->>CLI: Import result
    else Evidence denied
        CLI-->>Operator: Bounded rejection summary
    end
    Operator->>CLI: Generate report snapshot
    CLI->>DB: One read transaction
    CLI-->>Operator: Report files and SHA-256 manifest
    Dashboard->>DB: Read-only loopback query
```

```mermaid
flowchart LR
    CLI["CLI (Typer + Rich)<br/>autorecon / python -m autorecon"] --> Pipeline["Bounded Validation<br/>& Scope Policy"]
    Pipeline --> Store["SQLite Scope & Evidence Store<br/>(Rollback-Journal Mode)"]
    Store --> Reports["Snapshot Reporting<br/>JSON / CSV / HTML / PDF"]
    Store -->|SQLite URI mode=ro| API["Read-Only FastAPI<br/>(127.0.0.1:8765)"]
    API -->|Loopback GET + CORS| UI["React + Vite Dashboard<br/>(127.0.0.1:4172 / 4173)"]
```

| Subsystem | Location | Responsibility |
|---|---|---|
| **CLI & Configuration** | `autorecon/cli.py`, `autorecon/config.py`, `autorecon/commands/` | Typer entry points (`autorecon` and `python -m autorecon`), YAML/env/CLI configuration precedence, redacted config display, and structured exit codes (`0` success, `1` operational error, `2` invalid input/config, `3` unavailable/reserved operation). |
| **Scope & Policy Engine** | `autorecon/core/scope.py`, `autorecon/core/exceptions.py`, `autorecon/core/logger.py` | Normalizes domains, IPv4/IPv6 addresses, CIDRs, and web origins; enforces exclusions first; evaluates supplied DNS, peer, and redirect evidence offline. |
| **Evidence Models & Pipeline** | `autorecon/models/`, `autorecon/modules/`, `autorecon/utils/` | Strict Pydantic models for hostnames, HTTP, TCP ports, and directories; streamed local file reader (`1 MiB` / record caps) and bounded worker queue (`evidence_workers`, `evidence_queue_size`) keeping SQLite commits single-writer and transactional. |
| **Storage & Maintenance** | `autorecon/storage/` | `ScopeReview` repository, schema migrations, integrity verification, SQLite snapshot backup/restore, assessment lifecycle (`assessment_history.py`), batch fingerprints (`import_history.py`), and audit cleanup. |
| **Reporting Engine** | `autorecon/reporting/` | Single-snapshot collection (`snapshot.py`), rendering (`render.py`), multi-format bundle export (`export.py`), escaping/CSV formula protection, and SHA-256 manifest verification. |
| **Tool Version Checker** | `autorecon/integrations/tool_checker.py` | Isolated local version checks (`-version` / `--version`) for optional external binaries (`subfinder`, `httpx`, `nmap`) with timeouts and stripped child environments—never passing target data. |
| **Dashboard API** | `autorecon/dashboard_api/` | Loopback-only FastAPI app with Host/Origin/cross-site guards, seven `GET` endpoints, WAL rejection, SQLite `mode=ro` + `query_only=ON` + SQLite authorizer, and redacted error responses. |
| **Dashboard Frontend** | `dashboard/src/` | React 19 + TypeScript + Vite + Tailwind CSS + Recharts app featuring Overview, Hostnames, HTTP Observations, Audit, detail drawers, and snapshot-checked UTF-8 CSV export. |

---

## Tech Stack

- **Python (`>=3.12`)**: Typer, Rich, Pydantic v2, PyYAML, Jinja2, httpx, ReportLab, SQLite3
- **Dashboard API (optional `[dashboard]` extra)**: FastAPI, Uvicorn
- **Dashboard Frontend**: React 19, TypeScript 5.9, Vite 7, Tailwind CSS 4, React Router 7, Recharts 3, Lucide React
- **Tooling & Testing**: Pytest, pytest-cov, Ruff, Pyright (`basic`), pypdf, Vitest, Testing Library, Playwright

---

## Installation

### Prerequisites

- **Python**: `3.12` or later
- **Node.js & npm** *(only required for the dashboard frontend)*: Node.js `^20.19.0` or `>=22.12.0` (see [dashboard/package.json](dashboard/package.json))

### 1. Python CLI & Dashboard Backend

From the repository root (PowerShell on Windows):

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dashboard]"
```

For CLI and reporting only (without FastAPI/Uvicorn), install `.` instead of `".[dashboard]"`. For all development tools (`pytest`, `ruff`, `pypdf`, etc.), install `-r requirements.txt`.

Verify the installation:

```powershell
.\.venv\Scripts\autorecon.exe --version
.\.venv\Scripts\autorecon.exe config validate
```

### 2. Dashboard Frontend (Optional)

```powershell
npm.cmd --prefix dashboard ci
npm.cmd --prefix dashboard run build
```

> **Note:** The repository checkout and distribution contain **no pre-built assessment database** and **no sample production results**. Create/migrate a local SQLite database and open an assessment through `ScopeReview` before inspecting it in the dashboard.

---

## Configuration

Settings resolve in the following order of precedence (highest to lowest):

1. Command-local CLI options
2. Root CLI options (`--config`, `--timeout`, `--log-level`)
3. Environment variables (`AUTORECON_*`, see [.env.example](.env.example))
4. YAML file selected via `--config` / `AUTORECON_CONFIG`, or [config/default.yaml](config/default.yaml) in the working directory
5. Built-in defaults

Key defaults from [config/default.yaml](config/default.yaml):
- `results_dir: results`, `logs_dir: logs`, `log_level: INFO`
- `hostname_max_accepted: 1000`
- `evidence_workers: 1`, `evidence_queue_size: 8`, `evidence_record_bytes: 65536`, `evidence_batch_records: 10000`

Inspect effective settings (with paths and custom text redacted):

```powershell
autorecon config show
autorecon config validate
```

---

## CLI Usage

### Available Commands

| Command | Purpose |
|---|---|
| `autorecon` | Display the startup banner, initialize logging, and prepare `results_dir`. |
| `autorecon --version` / `version` | Print installed package version (`1.0.0rc1`). |
| `autorecon tools` | Check local availability and versions of `subfinder`, `httpx`, and `nmap`. |
| `autorecon config show` / `validate` | Print redacted effective settings or validate configuration and paths. |
| `autorecon scan --target <target> --dry-run` | Perform offline target syntax, configuration, and output path preflight. |
| `autorecon subdomains` | Validate or import local UTF-8 hostname lists under an approved assessment. |
| `autorecon hosts` | Validate or import local JSON Lines HTTP observations for accepted hostnames. |
| `autorecon ports [import]` | Validate target syntax or import supplied TCP port JSON Lines observations. |
| `autorecon directories [import]` | Validate a URL or import supplied directory path JSON Lines observations. |
| `autorecon db <subcommand>` | `status`, `verify`, `migrate`, `backup`, `restore`, `history`, `imports`, `transition`, `cleanup`. |
| `autorecon report <subcommand>` | `preview`, `generate`, or `verify` offline JSON/CSV/HTML/PDF report bundles. |

Use `autorecon --debug <command>` to include error categories and source locations on failures.

### Database Initialization & Maintenance

Initialize a new database or inspect/back up an existing rollback-journal SQLite database:

```powershell
autorecon db migrate --scope-db .\assessment.sqlite3
autorecon db status --scope-db .\assessment.sqlite3
autorecon db verify --scope-db .\assessment.sqlite3
autorecon db backup --scope-db .\assessment.sqlite3 --destination .\assessment-backup.sqlite3
autorecon db restore --backup .\assessment-backup.sqlite3 --scope-db .\restored.sqlite3
```

> Creating a database does not approve scope or open an assessment. Use `ScopeReview.approve` and `ScopeReview.open_assessment` (see [docs/API_DESIGN.md](docs/API_DESIGN.md#offline-scope-review)) to create an approved scope revision and pinned assessment UUID.

### Importing Supplied Evidence (Offline)

Preview imports safely with `--dry-run` (opens SQLite read-only), then omit `--dry-run` to commit:

```powershell
autorecon subdomains --target example.test --scope-db .\assessment.sqlite3 --assessment-id $assessmentId --authorized --input .\hostnames.txt --source inventory --dry-run
autorecon hosts --target example.test --scope-db .\assessment.sqlite3 --assessment-id $assessmentId --authorized --input .\observations.jsonl --source inventory --dry-run
autorecon ports import --scope-db .\assessment.sqlite3 --assessment-id $assessmentId --authorized --input .\ports.jsonl --dry-run
autorecon directories import --scope-db .\assessment.sqlite3 --assessment-id $assessmentId --authorized --input .\paths.jsonl --dry-run
```

- Files are bounded at **1 MiB** (`10,000` rows max for hostnames; `1,000` records max for HTTP, ports, and directories).
- Exit code `2` is returned if invalid input is supplied or if any imported row is rejected (even if valid rows in the same batch were accepted).

### Generating & Verifying Reports

```powershell
autorecon report preview --scope-db .\assessment.sqlite3 --assessment-id $assessmentId --operator-id $operatorId --authorized
autorecon report generate --scope-db .\assessment.sqlite3 --assessment-id $assessmentId --operator-id $operatorId --output-dir .\results --format all --authorized
autorecon report verify --report-dir $reportFolder
```

---

## Local Assessment Dashboard

The dashboard inspects one existing local SQLite database in rollback-journal mode over IPv4 loopback. Alongside **Overview**, **Hostnames**, **HTTP Observations**, and **Audit**, the Intelligence Center provides workflow, asset graph, analytics, evidence, timeline, comparison, and system health views. Assessment views use the selected assessment and its pinned scope revision.

### Start Both Local Processes

In **Terminal 1** (API server, defaults to `http://127.0.0.1:8765`):

```powershell
.\.venv\Scripts\python.exe -m autorecon.dashboard_api --database "C:\path\to\assessment.sqlite3" --frontend-origin http://127.0.0.1:4173
```

In **Terminal 2** (built frontend preview on `http://127.0.0.1:4173`):

```powershell
npm.cmd --prefix dashboard run preview
```

For Vite hot-reload development, start the backend with `--frontend-origin http://127.0.0.1:4172`, run `npm.cmd --prefix dashboard run dev`, and open `http://127.0.0.1:4172`. If you change the API `--port`, set `$env:VITE_API_BASE_URL = "http://127.0.0.1:<port>"` in the frontend terminal before running `dev` or `build`.

Open [Assessment Intelligence](http://127.0.0.1:4173/intelligence) to explore workflow, assets, analytics, evidence, timeline, comparison, and health. The assessment selector carries the scope context across views. See the [Intelligence Center guide](docs/INTELLIGENCE_CENTER.md) for controls and the scope of each view.

Open [Notification Center](http://127.0.0.1:4173/notifications) to review retained assessment and import activity, approval deadlines and report outcomes observed in the current tab. The monitoring view refreshes periodically while visible. See the [Notification Center guide](docs/NOTIFICATION_CENTER.md) and [configuration reference](docs/NOTIFICATION_CONFIGURATION.md).

Configure the [shared event journal](docs/SHARED_EVENT_HISTORY.md) to include trusted CLI operation history. The [offline tool evidence workflow](docs/EXTERNAL_TOOL_INTEGRATION.md) supports supplied Nmap, Subfinder and ProjectDiscovery HTTPX output.

Open **Advanced analytics** from Analytics to review recorded trends, freshness, data quality, and analyst insights. Use **Historical comparison** from Compare Assessments to review changes between pinned datasets. [Analytics guide](docs/ANALYTICS_AND_INSIGHTS.md) · [Historical comparison](docs/HISTORICAL_COMPARISON.md)

Open **Reports** to preview and export executive, technical, inventory, historical comparison, and data-quality reports. Download the report and its SHA-256 manifest for verification. [Report generation](docs/REPORT_GENERATION.md)

### Dashboard API Endpoints (GET Only)

- `GET /api/health`
- `GET /api/assessments`
- `GET /api/assessments/{assessment_id}/overview`
- `GET /api/assessments/{assessment_id}/hostnames`
- `GET /api/assessments/{assessment_id}/hostnames/{hostname}`
- `GET /api/assessments/{assessment_id}/observations`
- `GET /api/assessments/{assessment_id}/audit`
- `GET /api/intelligence/{assessment_id}`
- `GET /api/intelligence/{assessment_id}/evidence`
- `GET /api/system/health`

OpenAPI/Swagger routes are disabled, `Cache-Control: no-store` and strict CSP headers are enforced, and WAL-mode or malformed SQLite files are rejected fail-closed without modification.

### Startup Troubleshooting

| Symptom | What to Check |
|---|---|
| Backend unavailable | Open `http://127.0.0.1:8765/api/health` (or your configured `--port`), verify the backend terminal is running, and retry in the browser. |
| Missing or unreadable database | Pass an existing, readable local absolute path to `--database`. |
| Incompatible database | Ensure the file was initialized/migrated by AutoRecon and uses rollback-journal mode (WAL-mode databases are rejected). |
| Origin or CORS error | Open the exact IPv4 loopback origin passed to `--frontend-origin` (matching scheme, `127.0.0.1`, and port). |
| Port already in use | Free the port or select another port and align `--port`, `--frontend-origin`, and `VITE_API_BASE_URL`. |

---

## Security Boundaries & Limitations

- **Offline Only (No Live Target Contact):** AutoRecon has **no live DNS resolver, HTTP client for targets, port scanner, or directory brute-forcer**. `autorecon scan` only performs offline preflight checks. Live destination enforcement and DNS rebinding protection at connection time remain outside the current implementation.
- **Trusted Local Workstation Model:** Operator UUIDs act as local identity assertions, not OS-level authentication. Protect SQLite databases, backups, logs, and report bundles with restrictive filesystem permissions.
- **Read-Only Dashboard Guarantees:** The dashboard refuses remote/non-loopback clients, cross-site requests, database mutations, and audit cleanup. Browser CSV exports validate assessment/scope/revision consistency across every page and escape formula-like values.
- **Reporting Scope:** Report manifests provide SHA-256 tamper detection against the manifest itself (not cryptographic source signing), and vulnerability severity classification is not part of the evidence model.

See [SECURITY.md](SECURITY.md), [docs/SECURITY.md](docs/SECURITY.md), and [docs/DASHBOARD_SECURITY.md](docs/DASHBOARD_SECURITY.md) for full details.

---

## Project Structure

```text
AutoRecon/
├── autorecon/                  # Python package
│   ├── cli.py                  # Typer CLI composition and startup callback
│   ├── config.py               # Pydantic settings loader (CLI > env > YAML > defaults)
│   ├── banner.py               # Rich startup banner
│   ├── commands/               # Subcommands (subdomains, hosts, ports, directories, db, report, tools, config)
│   ├── core/                   # Scope policy engine, exceptions, logging
│   ├── models/                 # Pydantic models for supplied evidence
│   ├── modules/                # Hostname and HTTP service handlers
│   ├── storage/                # SQLite ScopeReview, migrations, backup/restore, history, import tracking
│   ├── reporting/              # Snapshot collector, JSON/CSV/HTML/PDF renderers, manifest verifier
│   ├── integrations/           # Isolated external tool version checker
│   ├── utils/                  # Bounded file reader, concurrent validation queue, path utilities
│   └── dashboard_api/          # Read-only loopback FastAPI server, SQLite RO guard, repository, schemas
├── dashboard/                  # Local React + TypeScript + Vite dashboard frontend
│   ├── src/
│   │   ├── charts/             # Recharts visualizations (EvidenceChart, ObservationSummary)
│   │   ├── components/         # Shared UI components (DataTable, CsvExport, DetailDrawer, filters, etc.)
│   │   ├── hooks/              # Read-only query and overview hooks
│   │   ├── layouts/            # Navigation metadata
│   │   ├── pages/              # Overview, Hostnames, HostnameDrawer, Observations, Audit
│   │   └── services/           # Loopback HTTP client, runtime contract decoders, CSV exporter
│   └── tests/                  # Playwright responsive browser checks
├── config/default.yaml         # Default configuration settings
├── docs/                       # Architecture, PRD, API, database, security, testing, and phase audits
├── scripts/                    # Offline synthetic evidence import benchmark
├── tests/                      # Offline Pytest suite covering CLI, scope, storage, reporting, and API
├── CHANGELOG.md
├── CONTRIBUTING.md
├── pyproject.toml
├── requirements.txt
└── SECURITY.md
```

---

## Testing & Verification

All default tests run **offline** using synthetic fixtures and disposable databases.

### Python Checks

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check autorecon tests scripts
.\.venv\Scripts\python.exe -m ruff format --check autorecon tests scripts
.\.venv\Scripts\python.exe -m pip check
```

### Dashboard Frontend Checks

```powershell
npm.cmd --prefix dashboard run typecheck
npm.cmd --prefix dashboard test
npm.cmd --prefix dashboard run build
```

To run Playwright viewport/browser checks (uses Chromium or `PLAYWRIGHT_CHANNEL=msedge`):

```powershell
npm.cmd --prefix dashboard run test:browser
```

GitHub Actions runs the Windows Python and dashboard quality gates on pushes and pull requests.

---

## Screenshots and Demo

The repository does not include production screenshots or real assessment screenshots. Prepare demonstrations with synthetic, clearly labeled data using [docs/DEMO_GUIDE.md](docs/DEMO_GUIDE.md). Dashboard screenshots must show only disposable fixtures and must not expose real hosts, credentials, database paths, or customer evidence.

---

## Release Status

The proposed pre-release is `1.0.0-rc.1`. Phase 20 classified the project **Beta ready** and did not support an automatic promotion to stable `1.0.0`. See [Phase 20 audit](docs/PHASE_20_AUDIT.md), [final release readiness](docs/FINAL_RELEASE_READINESS.md), and [v1 release checklist](docs/V1_RELEASE_CHECKLIST.md).

---

## License and Responsible Use

No project license has been selected in the repository. Do not redistribute or publish packages until the owner confirms the license. Review [docs/LICENSE_STATUS.md](docs/LICENSE_STATUS.md) for dependency, external-tool, authorized-use, and disclosure considerations.

---

## How to Contribute

Contributions that preserve AutoRecon's offline scope boundaries, audit guarantees, and read-only dashboard architecture are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/RULES.md](docs/RULES.md) for the complete ruleset.

### 1. Fork, Clone, and Create a Branch

1. Fork `https://github.com/santoshkumarmahato17/AutoRecon` on GitHub and clone your fork locally:
   ```powershell
   git clone https://github.com/<your-username>/AutoRecon.git
   cd AutoRecon
   ```
2. Create a descriptive feature or fix branch from the target base branch:
   ```powershell
   git checkout -b feat/short-description
   ```

### 2. Set Up Your Environment

1. Create a Python `3.12` virtual environment and install all development and dashboard dependencies:
   ```powershell
   py -3.12 -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
2. If working on the frontend, install locked npm dependencies:
   ```powershell
   npm.cmd --prefix dashboard ci
   ```

### 3. Pick an Area & Respect Layer Boundaries

| Contribution Area | Where to Edit | Related Tests & Docs |
|---|---|---|
| **CLI & Settings** | [autorecon/cli.py](autorecon/cli.py), [autorecon/config.py](autorecon/config.py), `autorecon/commands/` | [tests/test_cli.py](tests/test_cli.py), [tests/test_config.py](tests/test_config.py) |
| **Scope Policy & Evidence Models** | [autorecon/core/scope.py](autorecon/core/scope.py), `autorecon/models/`, `autorecon/modules/` | [tests/test_scope_review.py](tests/test_scope_review.py), [docs/API_DESIGN.md](docs/API_DESIGN.md) |
| **SQLite Storage & Maintenance** | [autorecon/storage/](autorecon/storage/scope_review.py) | [tests/test_database_management.py](tests/test_database_management.py), [docs/DATABASE.md](docs/DATABASE.md) |
| **Report Rendering & Export** | `autorecon/reporting/` | [tests/test_reporting.py](tests/test_reporting.py) |
| **Read-Only Dashboard API** | `autorecon/dashboard_api/` | [tests/test_dashboard_api.py](tests/test_dashboard_api.py), [docs/DASHBOARD_API.md](docs/DASHBOARD_API.md) |
| **Dashboard UI & CSV Export** | `dashboard/src/`, `dashboard/tests/` | `dashboard/src/**/*.test.ts*`, [docs/DASHBOARD_DESIGN.md](docs/DASHBOARD_DESIGN.md) |
| **Documentation & Tests** | `docs/`, `tests/` | [docs/TESTING.md](docs/TESTING.md), [docs/RULES.md](docs/RULES.md) |

### 4. Core Engineering Rules

- **Keep layers separated:** CLI presentation (`commands/`), policy (`core/`), validation (`models/`), persistence (`storage/`), reporting (`reporting/`), and the read-only API (`dashboard_api/`) each own distinct responsibilities.
- **Preserve offline & scope safety:** Never introduce live target network calls, unpinned scope lookups, or writable SQLite connections in `dashboard_api`. Keep external subprocess arguments as arrays with timeouts and stripped environments.
- **Protect sensitive data:** Never commit real assessment evidence, `.sqlite3` databases, logs, credentials, or `.env` files. Redact sensitive values in CLI output, API errors, and audit records.
- **Use synthetic fixtures:** Add focused tests for both expected behavior and failure/rejection paths using disposable databases and synthetic data that run completely offline.
- **Manage dependencies carefully:** Update dependencies one at a time, review `pyproject.toml` ranges or `dashboard/package-lock.json` diffs, and re-run `pip check` and affected tests.

### 5. Verify, Commit, and Open a Pull Request

Run all Python and (if applicable) dashboard checks before committing:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check autorecon tests scripts
.\.venv\Scripts\python.exe -m ruff format --check autorecon tests scripts
.\.venv\Scripts\python.exe -m pip check
npm.cmd --prefix dashboard run typecheck
npm.cmd --prefix dashboard test
npm.cmd --prefix dashboard run build
```

Commit only your intended source/doc/test changes (never logs, `.venv/`, `results/`, or local databases), push your branch to your fork, and open a Pull Request that includes:
- A clear summary of the change and why it is needed
- Expected behavior and edge cases covered
- Exact test commands and results observed locally

### 6. Reporting Security Issues

Do **not** open public GitHub issues for security vulnerabilities. Follow [SECURITY.md](SECURITY.md) to report issues privately with synthetic reproduction steps, affected version, and OS details.

---

## Documentation

- **Guides & Policies:** [Operator Guide](docs/OPERATOR_GUIDE.md) · [Engineering Rules](docs/RULES.md) · [Security Requirements](docs/SECURITY.md) · [Dashboard Security](docs/DASHBOARD_SECURITY.md) · [Testing Plan](docs/TESTING.md)
- **Design & Specs:** [PRD](docs/PRD.md) · [Architecture](docs/ARCHITECTURE.md) · [Modules](docs/MODULES.md) · [API Design](docs/API_DESIGN.md) · [Database Design](docs/DATABASE.md)
- **Dashboard Docs:** [Dashboard PRD](docs/DASHBOARD_PRD.md) · [Dashboard Architecture](docs/DASHBOARD_ARCHITECTURE.md) · [Dashboard API](docs/DASHBOARD_API.md) · [Dashboard Design](docs/DASHBOARD_DESIGN.md) · [Dashboard Tasks](docs/DASHBOARD_TASKS.md)
- **Releases & Audits:** [Changelog](CHANGELOG.md) · [Release Notes](docs/RELEASE_NOTES.md) · [Development Roadmap](docs/DEVELOPMENT_ROADMAP.md) · [Phase 11 Audit](docs/PHASE_11_AUDIT.md)
