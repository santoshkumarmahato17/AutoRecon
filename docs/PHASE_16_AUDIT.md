# Phase 16 audit

Phase 16B adds the optional shared CLI journal and audited notification lifecycle. See the [Phase 16B audit](PHASE_16B_AUDIT.md) for current coverage.

## Starting point

Work began from `010b8b4` on `phase-10-assessment-reporting` with a clean working tree. The Phase 15 audit and code show that the reporting API binds read-only previews and exports to a pinned assessment and snapshot digest. The browser already retained bounded export history and verified files locally. The workspace boundary-fix commit added five regression fixes. The Phase 16 live smoke exercises the existing report preview, download, manifest verification and changed-artifact check before opening Notification Center.

## Implemented

- Dashboard route `/notifications` with summary, retained timeline, scoped filters, links, details and pagination.
- Read-only `GET /api/events` and `GET /api/events/rules` over audit, batch and pinned approval data. The design reuses the current SQLite authorizer and introduces no database schema or migration.
- Derived warnings for incomplete or invalid evidence, batch rejections and duplicates, missing provenance and pinned approval expiration. Lifecycle changes and assessment creation follow recorded audit decisions.
- Current database readiness and current-tab export success, generation errors, verification failures and digest mismatches. No request or file payload is recorded by monitoring.
- Deterministic projection identifiers, existing batch replay support and explicit source truncation. The browser pauses periodic refresh when hidden and displays the last successful check.

## Verification

| Check | Result |
| --- | --- |
| Full Python suite with the production Edge smoke enabled | 390 passed in 76.31 seconds. Starlette emitted its existing test-client deprecation warning. |
| Dashboard unit suite | 88 passed across 13 files. |
| Playwright in Edge | 8 passed, including the mobile Notification Center flow. Node reported the terminal color configuration warning. |
| TypeScript and production build | Passed. Vite built in 7.17 seconds. |
| Ruff, formatting and pip dependencies | Passed. |
| Git and local preview | Diff whitespace check passed. The local preview returned HTTP 200 for Notification Center, reported a ready database, and returned 12 notifications and 31 timeline rows from the disposable copy. |

The production smoke verified the Phase 15 artifact and manifest, a changed artifact, the corresponding Notification Center report events, a read-only scoped timeline response, and a 390 px viewport. The first run exposed a request race in the test. Selecting a comparison already starts a request, so the smoke now reads that response before requesting subsequent views. The complete Python rerun passed.

The changes remain in the working tree of `phase-10-assessment-reporting`. No commit or push was made.

## Performance

Measured 20 calls per case on Windows against a disposable SQLite copy seeded with 10,000 additional audit rows and 10,000 additional import batches. Calls opened a new read-only snapshot and returned a 25-row page. Measurements exclude HTTP transport and rendering.

| View | Median | Slowest | Matching window |
| --- | ---: | ---: | ---: |
| Global timeline | 104.74 ms | 121.76 ms | 3,504 events |
| Pinned assessment timeline | 127.03 ms | 168.87 ms | 3,502 events |
| Pinned assessment notifications | 120.94 ms | 138.24 ms | 2,502 notifications |

The source caps triggered, repeat reads completed, and the disposable database SHA-256 remained identical. There are no new indexes. These measurements are from one machine and are not throughput guarantees.

## Remaining limitations

The system has no shared retained history for CLI verification, backup, restore, migration or report generation, and no records for rolled-back imports, application startup failures or dependency warnings. The monitor shows current database readiness but does not run integrity verification automatically. The timeline keeps tab-local report events in a separate section. Review and resolution decisions are not persisted. Notification coverage is therefore partial against the full Phase 16 brief.
