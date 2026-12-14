# Phase 12 audit

Work began from `27acd48` on `phase-10-assessment-reporting`. Inspection covered offline evidence authorization and audit, assessment history and SQLite schema, Phase 10 report generation, and the dashboard. The dashboard already had an assessment selector, charts, a read-only API client, detail drawers, four views, and CSV exports. Phase 12 builds on those components and keeps reporting and database maintenance in the CLI.

## Implemented views and data

| View | Source and interaction |
| --- | --- |
| Assessment Intelligence | Assessment lifecycle and scoped evidence totals, HTTP and port distributions, dated imports, and recent activity. |
| Workflow | Ten interactive stages with recorded status, related records or events, and explicit unavailable states when the history is incomplete. |
| Asset Graph | Approved domain rules and returned observation values drive nodes and edges. Users can pan, zoom, drag, search, filter, and inspect linked assets. |
| Analytics | Evidence distribution, HTTP and directory response families, port states, and import quality and activity. Rules flag high rejection share, duplicates, unknown port states, and missing evidence categories for analyst review. |
| Evidence Explorer | Filtered, paginated evidence with repeatable ordering and scoped provenance details. |
| Assessment Timeline | Recorded audit and lifecycle events, with date, outcome, and category filters. Supported batch links open the evidence explorer. |
| Compare Assessments | Aggregate evidence and outcome differences, with observation samples compared by canonical identity and reported state. |
| System Health | Read connection and schema status, database size, recorded totals, backend API version, and frontend version. |

The three added GET routes are `/api/intelligence/{assessment_id}`, `/api/intelligence/{assessment_id}/evidence`, and `/api/system/health`. Queries read existing evidence, import, lifecycle, scope, and audit tables. They add grouped counts, bounded event and activity projections, and a parameterized evidence union whose filters apply before pagination. No schema migration or dependency was added. [API contract](DASHBOARD_API.md)

## Security and limits

Tests exercise the existing loopback, exact-origin, read-only SQLite, and method restrictions. The intelligence fixtures cover unknown assessments, pinned scope isolation, invalid inputs, response redaction, optional migrated tables, and database byte equality. Existing report and CSV regression checks cover escaping and formula injection. The browser uses offline fixtures and loopback requests.

- The asset sample reads up to 75 evidence records and renders up to 60 nodes. Counts and times on a node apply to the sample. The API supplies up to 100 approved domains.
- The timeline shows at most 100 recent recorded events. Activity includes at most 90 recorded days. Legacy databases and retained history may leave gaps.
- Comparison totals cover stored records. Observation differences compare up to 50 recent rows per type per assessment. A one-sided result describes presence in the sample. The stored history does not establish removals.
- Some workflow timestamps, report execution history, database verification, and backup metadata are unavailable through the dashboard. Rejected values remain redacted. Database integrity verification and backups are CLI operations.

## Verification and performance

The full Python suite passed 330 tests, including the opt-in browser/API smoke, with one Starlette/httpx test-client deprecation warning. Ruff lint, Ruff formatting for 77 files, and pip dependency consistency passed. CLI version reported `AutoRecon 0.1.0`.

The dashboard passed 68 unit tests in 10 files and 5 Edge Playwright tests. The responsive intelligence tests covered all eight views at 390 and 1440 pixels. The browser runner emitted a `NO_COLOR` warning with `FORCE_COLOR` set. TypeScript and the production build passed. Earlier Vitest runs encountered a Windows worker startup timeout. The full rerun used one unit-test worker.

Six screenshots of the synthetic overview, workflow, and asset graph are in `results/phase12-screenshots`. Set `PLAYWRIGHT_CAPTURE=1` when running the browser tests to recreate the captures.

On Windows with a disposable migrated fixture containing two assessments, ten warm in-process ASGI requests per endpoint gave the following medians. SQLite SHA-256 was unchanged. These times exclude browser, socket, and rendering overhead.

| Projection | Median | Response bytes |
| --- | ---: | ---: |
| Intelligence summary | 9.70 ms | 2,327 |
| Evidence page of up to 20 rows | 9.95 ms | 2,561 |
| System health | 6.68 ms | 181 |
