# Phase 17B audit

Phase 17B delivers the offline target preflight portion of the brief. The existing Nmap, Subfinder, and HTTPX normalizers and their evidence import workflows retain their previous behavior.

## Implemented and checked

- The preflight requires explicit acknowledgement and an active pinned assessment. Operators can also supply the expected revision. A changed binding or an approval that expires during validation causes rejection.
- The preflight bounds the target list to 32 entries and evaluates every target without expanding the list. It accepts literal addresses for Nmap evidence, DNS names for Subfinder evidence, and previously accepted hostnames with an approved standard HTTP(S) origin for HTTPX evidence.
- Evidence database reads use a local rollback-journal SQLite file in read-only mode. A successful receipt discloses only the selected tool profile, assessment ID, pinned revision, and count. There are no new dashboard routes, write paths, or migrations.
- The Windows CLI smoke validated an in-scope documentation address against a disposable assessment. The database SHA-256 matched before and after. Targeted regression tests additionally verify the absence of journal writes, DNS lookups, and subprocess calls.

## Coverage limit

Phase 17B remains partial. There is no live tool manager, executable launch profile, execution-time version check, process timeout, cancellation, execution state journal, or run-to-import pipeline. The existing journal still records authorized offline operations. The preflight is an offline validation receipt and cannot serve as launch authorization.

Commands and scope behavior are documented in the [tool evidence lifecycle](TOOL_EXECUTION_LIFECYCLE.md).

## Verification

The Windows Python suite passed 412 tests, including the production Edge smoke. The targeted run passed 16 preflight and offline adapter tests. Ruff lint and formatting checks, pip dependency checks, and the Git whitespace check passed. Pytest reported the existing Starlette test-client deprecation warning.

The dashboard passed 89 unit tests across 13 files and all 9 Playwright tests in Edge. TypeScript and the Vite production build passed. Playwright reported the existing terminal color warning. Verification ran on phase-10-assessment-reporting. The tested offline changes were prepared for review on phase-17b-offline-preflight.
