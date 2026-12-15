# Phase 11 Plan — Final Testing, Security Review & Release Readiness

**Baseline branch:** `phase-10-assessment-reporting` (`27acd48`)  
**Target release candidate:** `0.1.0`  
**Scope:** Offline assessment evidence management CLI, SQLite storage & lifecycle maintenance, multi-format snapshot reporting, and optional localhost-only read-only dashboard.

## 1. Repository Inspection Summary

### Existing Architecture
- **CLI & Config (`autorecon/cli.py`, `autorecon/config.py`, `autorecon/commands/`)**: Typer CLI (`autorecon` and `python -m autorecon`) with `CLI > env > YAML > defaults` precedence and redacted `config show`.
- **Scope Policy & Evidence Validation (`autorecon/core/scope.py`, `autorecon/models/`, `autorecon/modules/`)**: Offline policy evaluating domains, IPv4/IPv6, CIDRs, web origins, supplied DNS/peer/redirect evidence, and strict bounded JSONL/text inputs.
- **Bounded Processing (`autorecon/utils/evidence_file.py`, `autorecon/utils/evidence_concurrency.py`)**: Streamed file reading (1 MiB cap, bounded record lengths and counts) and ordered worker queue keeping all SQLite commits single-writer and transactional.
- **Storage & Maintenance (`autorecon/storage/`)**: Rollback-journal SQLite (`user_version = 1`), pinned scope revisions, lifecycle transitions, import batch fingerprints, snapshot backups, guarded restore, and explicit retention cleanup.
- **Reporting (`autorecon/reporting/`)**: Single-snapshot collector (`MAX_ROWS = 25,000` per section), JSON/CSV/HTML/PDF renderers, and SHA-256 `manifest.json` bundle verification.
- **Dashboard (`autorecon/dashboard_api/`, `dashboard/`)**: Loopback-only (`127.0.0.1`) FastAPI server opening SQLite with `mode=ro`, `PRAGMA query_only=ON`, WAL rejection, and SQLite authorizer; React 19 + TypeScript + Vite UI with Overview, Hostnames, HTTP Observations, Audit, and snapshot-checked CSV export.

### Initial Findings & Inconsistencies Identified
1. **Stale documentation status**:
   - `TASKS.md` leaves Phase 9 verification items unchecked (`[ ]`) despite `docs/PHASE_9_AUDIT.md` and passing test suites.
   - `docs/PRD.md` still describes the workspace as implementing only Phases 1–3 and offline hostname/HTTP imports.
   - `docs/TESTING.md` and `docs/PHASE_10_AUDIT.md` cite `328 Python tests` while current baseline collection is 328 items (`327 passed, 1 skipped` on Windows).
2. **Legacy command messages**: `autorecon/commands/records.py` retains Phase 2 unavailability wording (`"is unavailable in Phase 2."`) for top-level `history` and legacy `report --scan-id`.
3. **Missing Phase 11 deliverables**: `docs/INSTALLATION.md`, `docs/SECURITY_REVIEW.md`, and `docs/KNOWN_LIMITATIONS.md` do not yet exist; `docs/PHASE_11_AUDIT.md` and `docs/RELEASE_NOTES.md` need full Phase 11 verification results, packaging checksums, and performance data.
4. **Untracked local user files**: `.agents/`, `AutoRecon-notes.txt`, `skills-lock.json`, and `tatus --short` exist in the working tree and must remain untouched.

## 2. Execution Plan

| Step | Owner | Planned Activities |
|---|---|---|
| **Step 1 — Inspection** | Coordinator + `sec-auditor` | Complete deep inspection of codebase, docs, git state, and inconsistencies; finalize this plan before edits/builds. |
| **Step 2 — Comprehensive Testing** | `test-runner` | Run `pytest`, `vitest`, Playwright E2E (`test:browser`), `ruff check`, `ruff format --check`, `pip check`, `tsc --noEmit`, `vite build`, CLI help/version/dry-run/db/report smoke checks. Fix any genuine failures with regression tests. |
| **Step 3 — Security Review** | `sec-auditor` + Coordinator | Audit all 15 security domains (authorization, pinned scope, exclusions, isolation, input caps, JSONL, SQLite, audit redaction, report/CSV/HTML/PDF injection, path traversal, subprocesses, dashboard loopback/RO boundaries, dependency audit) and document honest gaps in `docs/SECURITY_REVIEW.md`. |
| **Step 4 — Performance & Reliability** | `test-runner` | Run `scripts/benchmark_offline_evidence.py` and measure 10k hostname / 1k JSONL imports, memory (`tracemalloc`), DB backup/restore, duplicate retry handling, rollback, report generation, dashboard pagination/filtering, and cancellation/failure recovery. |
| **Step 5 — Packaging** | `packager` | Build wheel and sdist, inspect archive contents against `MANIFEST.in`, generate SHA-256 checksums, test clean Windows `.venv` install and end-to-end CLI/report execution without leaving repo artifacts untracked or polluting user files. |
| **Step 6 — Documentation** | Coordinator | Create/update `docs/PHASE_11_AUDIT.md`, `docs/RELEASE_NOTES.md`, `docs/INSTALLATION.md`, `docs/SECURITY_REVIEW.md`, `docs/KNOWN_LIMITATIONS.md`, `README.md`, `docs/DEVELOPMENT_ROADMAP.md`, and `TASKS.md`. |
| **Step 7 — Final Report** | Coordinator | Deliver the 11-part verification report with exact observed outputs; make no Git commit, tag, push, or GitHub release without explicit permission. |

## 3. Non-Negotiable Constraints
- Preserve all existing working functionality and user/untracked files.
- Keep the dashboard strictly localhost-only (`127.0.0.1`) and read-only.
- Clearly distinguish implemented offline evidence management from unimplemented live target scanning/enforcement.
- Do not commit, push, tag, or publish a release unless explicitly instructed.
