# AutoRecon boundary walkthrough

AutoRecon imports and organizes supplied assessment evidence. Its dashboard is a read-only local view, and its CLI owns imports, assessment maintenance, and filesystem reports. This walkthrough assumes one analyst using a trusted workstation and a rollback-journal SQLite database.

## Setup and scope

- Reviewed commit `35286f2` on `phase-10-assessment-reporting`. Application source, tests, and tracked configuration stayed untouched.
- Used synthetic hostnames, reported HTTP responses, a TCP port record, a directory record, two populated assessment revisions and an empty assessment. The browser used the Vite development server and real FastAPI API on `127.0.0.1:4182` and `127.0.0.1:8766`. The built-in browser was unavailable, so Playwright launched local Edge. Exploratory logs and scripts are under `results/walkthrough`.
- This is a local functional walkthrough. Text tests used punctuation, structured-looking text, emoji, RTL Unicode and inert markup. Active injection payloads, exploit reproduction, external targets, and real assessment data were outside the run.
- The app has no login screen or session authorization layer. It accepts configured loopback origins and uses a pinned assessment in its read-only projections. I checked fresh browser contexts, missing selections, unknown and malformed IDs, and origin/host rejection. Operator acknowledgement, ownership and scope checks apply to the CLI workflows.

## Tested flows

### Dashboard

Opened all 13 routes with a populated assessment, an empty assessment, no selection and an invalid selection. Opened the 13 populated views again at 390 px. Tested an unknown route redirect, browser back/forward across views, and an uppercase assessment ID in a deep link.

| Route | Controls and transitions exercised |
| --- | --- |
| `/` | Assessment selection gate, overview data, period control through the existing workflow, refresh, and unknown-route redirect. |
| `/hostnames` | Search blank, one character, Unicode/RTL, punctuation and 10,001 characters; source and audit handoff; sorting, pagination, details, Escape and CSV. |
| `/observations` | Exact status blank, zero, negative, decimal, maximum safe integer, `NaN` and `403`; hostname, scheme, outcome, response family, TLS and date filters; details, scope switch and CSV. |
| `/audit` | Event, decision, reason and date filters; clear dates, detail drawer, pagination, sort and CSV; compared displayed events with the intelligence timeline. |
| `/intelligence` | Populated and empty metrics, UTC activity, pinned revision and evidence summaries. |
| `/workflow` | Workflow stage details, retained related evidence, unavailable-state display and drawer close. |
| `/assets` | Search through the 4,096-character UI limit, apply/reset, zoom controls, fit, node selection, detail drawer, hide isolated nodes and SVG download. Existing browser checks cover the relationship graph and keyboard selection. |
| `/analytics` | Basic view and advanced date and freshness forms; blank required threshold, zero, negative, one, decimal, maximum safe integer, equal thresholds and reversed dates. Existing workflows exercise summary comparison and the 7-day freshness threshold. |
| `/evidence` | Blank submit, numeric status validation, mixed evidence/port-state filters, rejected-evidence handoff, scoped record link and detail drawer. |
| `/timeline` | Category, outcome and UTC date filters, including a reversed range. |
| `/compare` | Basic and historical selectors, assessment swap, relationship category, leap-year window and browser vs. API date validation. |
| `/reports` | Missing comparison, preview and rapid repeat click, inventory selection, format generation, JSON and manifest downloads, local checksum verification, tampered file, null manifest, oversized manifest and oversized artifact, stale snapshot recovery and an upper-bound single date. |
| `/system` | Read-only database status, SQLite version and counts, independent of the assessment selector. |

All 84 browser cases completed. The browser recorded an injected HTTP 503, an injected malformed HTTP 200, an injected transport error (`net::ERR_FAILED`) and an injected report export HTTP 409. Each recovered using the available retry or refresh action. The single-bound report test triggered the real API's HTTP 422. There were 132 `net::ERR_ABORTED` entries during navigation, filter changes and repeated actions. Playwright captured zero `pageerror` events or attempts to reach external origins. The browser verifies files locally and has no upload endpoint. The report boundary cases used files one byte over the 4 MiB artifact and 64 KiB manifest limits.

### API

The matrix sent 665 requests across all 16 routes. It varied required IDs, missing queries, unexpected keys, permitted enums, page and length boundaries, decimal and oversized integers, `NaN`, leap and impossible dates, malformed timestamps, offsets, Unicode and inert markup. It sent empty and `null` POST requests to each GET route. JSON policy responses were checked with a disposable database, and the SQLite SHA-256 stayed identical after the matrix.

| Routes | Additional cases |
| --- | --- |
| `/api/health`, `/api/system/health`, `/api/assessments` | Ready and unconfigured databases, foreign `Host` and `Origin`, invalid list state/sort/direction. |
| `/api/assessments/{id}/overview` | Supported periods, boundary periods, malformed/upper-case/unknown IDs, repeated period parameter. |
| `/api/assessments/{id}/hostnames`, `/api/assessments/{id}/hostnames/{hostname}` | Search length, provenance source and page bounds, accepted/rejected view, wrong-scope or missing hostname. |
| `/api/assessments/{id}/observations`, `/api/assessments/{id}/audit` | Status codes 99/100/599/600, filters and sort, timestamps, audit revision mismatch, wrong assessment and audit vocabulary. |
| `/api/intelligence/{id}`, `/api/intelligence/{id}/evidence` | Empty or wrong assessment, evidence type, batch/record IDs, age windows and mixed evidence filters. |
| `/api/intelligence/{id}/analytics`, `/api/intelligence/{id}/comparison` | Threshold limits, explicit UTC windows, missing/same/unknown comparison ID, comparison category and 50-row cap. |
| `/api/intelligence/{id}/assets`, `/api/intelligence/{id}/assets/{asset}`, `/api/intelligence/{id}/assets/{asset}/history` | Search lengths 4,096 and 4,097, filter flags, evidence window bounds, malformed/missing asset IDs and comparison bindings. |
| `/api/intelligence/{id}/report` | Report types, dates, selection, unknown or repeated section, pages, flags, formats, exact and stale snapshot digests. |

HTTP results were `200 × 264`, `422 × 330`, `405 × 32`, `404 × 33`, `409 × 1`, `403 × 1`, `400 × 1`, and `503 × 3`. The three server errors were the explicit unconfigured-database probes. Cross-assessment asset detail and invalid record/scope requests were checked without attempting to access any external system.

### CLI and filesystem boundaries

The isolated CLI matrix executed 144 cases. Exit codes were `0 × 67`, `1 × 3`, `2 × 70`, and `3 × 4`. It checked command help and startup, offline `scan` and target syntax, configuration loading and numeric flags, the four import dry runs, authorization and malformed IDs, backup destination collisions, restore confirmation, database verification and scoped history, legacy report generation in each format, and report verification. The source database checksum stayed identical. Backups, restore targets, evidence files and report folders were created inside the disposable fixture directory.

An input 1 byte over the 1 MiB limit was rejected in port and directory dry runs. Hostname and HTTP dry runs intentionally validate the assessment and file path without parsing the file. That distinction is documented in `docs/OPERATOR_GUIDE.md:60` and explains why those two preflights accepted existing oversized files. The regression suite covers the actual importer size checks. Direct execution of third-party tool binaries was excluded. Tool-checker tests use mocked executables.

## Findings

The examples use the fixture IDs in `results/walkthrough/fixtures/context.json`. Substitute `88d32b4e-a148-41bd-9a9e-67fe1c4b0178` for `<first>` and `a0dc43d6-f40b-4eb4-b452-8adda88c71dd` for `<second>`. Use `http://127.0.0.1:4182` for browser routes and `http://127.0.0.1:8766` for API requests.

### 1. Medium — Audit hides valid port and directory decisions behind “Unrecognized”

- **Reproduce:** Import one valid synthetic port and directory record into the same assessment. Open `/audit?overviewAssessment=<first>` and `/timeline?overviewAssessment=<first>`. The audit table contains two rows with the event and reason both rendered as `Unrecognized`. The timeline identifies `port import` and `directory import` and shows their actual decision codes.
- **Expected:** Audit shows the same recognized event kinds and decision codes and offers filters for both import families.
- **Actual and logs:** `GET /api/assessments/<first>/audit` returned 200 and two `unrecognized/unrecognized` rows. Adding `?kind=port_import` returned `422 invalid_input`. The intelligence endpoint returned `200` with `port_import / port_observation_accepted` and `directory_import / directory_observation_accepted`. The browser logged no exception for the audit table. This is a projection mismatch, so an analyst can miss valid decisions or mistake them for bad records.
- **Root cause and fix plan:** The older `AuditKind` and reason allowlists omit newer recognized events in `autorecon/dashboard_api/schemas.py:18` and `:35`. `autorecon/dashboard_api/repository.py:175` replaces excluded values. Extend the shared safe allowlists and matching labels in `dashboard/src/services/contracts.ts:50` and `dashboard/src/pages/Audit.tsx:29`. Keep genuinely unknown values redacted. Add a port/directory import fixture and assert both rows and filters.

### 2. Low — Valid uppercase assessment IDs fail dashboard deep links

- **Reproduce:** Open `/hostnames?overviewAssessment=<first>` and verify the inventory loads. Uppercase the UUID in that URL and open it again in the same browser.
- **Expected:** Both spellings open the same assessment. The UUID represents the same value.
- **Actual and logs:** The uppercase link displays `Assessment unavailable`. The browser's assessment list request succeeds, and the scoped hostname request is never issued. The API accepts the same uppercase path and returned `200` with three hostnames and the canonical lowercase ID.
- **Root cause and fix plan:** `dashboard/src/App.tsx:57` reads the raw string and `:67` compares it case-sensitively with API IDs. Normalize a valid incoming UUID once and keep invalid IDs on the existing error path. Add route coverage for both spellings.

### 3. Low — Historical comparison applies different inclusive date limits in the browser and API

- **Reproduce:** In the historical comparison view, select `second`. Enter `2024-01-01` through `2025-01-01` and apply. Send the same dates to `GET /api/intelligence/<first>/comparison?comparison=<second>&start=2024-01-01&end=2025-01-01`.
- **Expected:** The browser and API agree on the documented 366-calendar-date maximum.
- **Actual and logs:** The browser displays `Choose a chronological UTC range of up to 366 days.` and sends no comparison request with those dates. The API returned HTTP 200 for the 367 inclusive calendar dates. Analytics and reports returned HTTP 422 for that same span. Ending on `2024-12-31` returned 200 in both paths.
- **Root cause and fix plan:** `autorecon/dashboard_api/historical_comparison.py:64` delegates to `EvidenceQuery`, whose `timedelta(days=366)` comparison at `autorecon/dashboard_api/intelligence.py:140–147` allows 367 inclusive dates. The browser uses a 365-day difference at `dashboard/src/pages/AdvancedAnalytics.tsx:149–150` and `dashboard/src/pages/HistoricalComparison.tsx:140–141`. Define one inclusive-calendar limit and test 366 and 367 dates over a leap year in both clients.

### 4. Low — Timeline treats reversed input as a valid empty result

- **Reproduce:** Open Assessment Timeline for `first`. Set From date to `2024-02-29` and To date to `2023-01-01`.
- **Expected:** The form identifies the reversed range and prompts the analyst to correct it.
- **Actual and logs:** It displays `No recorded activity matches this view.` There is no validation alert, new API request, or browser exception because the filters are applied in memory.
- **Root cause and fix plan:** `dashboard/src/pages/Intelligence.tsx:164–185` compares each row with the two strings independently. Validate the order before filtering. Reuse the inline date error pattern from Advanced Analytics and add a reversed-range test.

### 5. Low — Report date control offers a start date the API rejects after implicit range expansion

- **Reproduce:** Open Reports for `first`. Set only From date to `9999-12-30` and choose **Preview report**.
- **Expected:** The browser blocks this single-bound value with a date-specific explanation, or documents and previews a valid bounded interval.
- **Actual and logs:** HTML validity is `true` for `9999-12-30`. `GET /api/intelligence/<first>/report?…&start=9999-12-30` returns `422 invalid_input`. Edge logs `Failed to load resource: the server responded with a status of 422 (Unprocessable Entity)`. The report view says `Could not preview report` and describes the database as potentially unavailable, so the analyst gets no actionable date feedback.
- **Root cause and fix plan:** `dashboard/src/pages/ReportBuilder.tsx:148` only checks range math when both fields are filled, and the input at line 180 permits `9999-12-30`. `autorecon/dashboard_api/analytics.py:67–81` expands a single bound to a 90-day interval and rejects the overflow. Reuse the same bounded single-date calculation in the form and surface a date-specific error before submitting. Add tests at the last valid starting date and one day after.

## Evidence and remaining coverage

- Raw matrices are [API](results/walkthrough/fixtures/api-results.json), [browser](results/walkthrough/fixtures/browser-results.json), and [CLI](results/walkthrough/fixtures/cli-results.json). They distinguish fixture IDs, status codes, expected failures and canceled requests from page exceptions. The matrices and synthetic database are ignored by Git.
- The isolated fixtures exercise supported synthetic data and targeted extremes. They do not enumerate the Cartesian product of every filter, byte length, locale, browser or machine. Windows and Edge were used here. No external services or production assessment data were tested.

| Regression check | Result |
| --- | --- |
| Python suite with `AUTORECON_DASHBOARD_LIVE=1` | 378 passed, 0 skipped, 1 warning in 76.43 s. Starlette warns that using `httpx` with `TestClient` is deprecated. |
| Dashboard Vitest | 79 passed in 12 test files in 82.01 s. |
| Dashboard production build | Passed, including `tsc --noEmit`. Vite built in 6.90 s. |
| Dashboard Playwright | 7 passed in 20.9 s. Node warned that `FORCE_COLOR` overrides `NO_COLOR`. |
| Source and fixture integrity | `git diff --exit-code` and `git diff --check` passed. Git showed only the new `walkthrough.md`. The original disposable database checksum matched before and after the API and CLI matrices. |

To restart the walkthrough backend after stopping it, run this in PowerShell from the repository root.

```powershell
.\.venv\Scripts\python.exe -m autorecon.dashboard_api --database results/walkthrough/fixtures/private-assessment.sqlite3 --port 8766 --frontend-origin http://127.0.0.1:4182
```

Start Vite in a second PowerShell window from the same folder.

```powershell
$env:VITE_API_BASE_URL = 'http://127.0.0.1:8766'
npm.cmd --prefix dashboard run dev -- --host 127.0.0.1 --port 4182 --strictPort
```

**Verdict:** Fix the audit vocabulary mismatch first. It hides meaningful provenance during routine review. The other findings affect deep links and date-boundary feedback.
