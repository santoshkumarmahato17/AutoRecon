# Phase 14 audit

Work began on `phase-10-assessment-reporting` at `27acd48`, with Phase 12 and 13 changes in the existing Git index and working tree. Inspection covered the dashboard transport, selector, chart and evidence views, SQLite read-only authorizer, pinned scope resolution, asset and relationship derivation, and retained import and audit metadata.

The Phase 12 and 13 baseline passed four focused API tests and both existing Edge intelligence tests at mobile and desktop widths. The baseline production build passed. Phase 14 keeps the existing analytics and comparison views available and adds advanced views on the same routes.

## Data and security model

Two GET routes serve analytics and historical comparison. The dashboard reuses existing scopes, observations, batches, and audit records. Comparison resolves both pinned bindings within a single transaction. Date and page values are validated, and request values used in SQL are bound as parameters. Detection and review rules project redacted evidence and recorded decision metrics. All browser and performance tests use synthetic local data.

Phase 14 changes no SQLite schema or runtime dependencies. Snapshots retain their existing loopback, exact-origin, file validation and read-only safeguards. The dashboard continues to display imported claims and recorded activities. Evidence gaps and differences describe dataset coverage.

## Comparison boundaries

Identities are based on canonical asset, observation or relationship values. Differences in reported fact sets produce changed entries when the evidence window supports the conclusion. Reported-state and provenance fingerprints support comparison without using private importer context or batch fingerprints. Equivalent scope rules can compare across revision numbers. Different or unavailable rules make one-sided inferences uncertain.

Each comparison side reviews up to 1,000 evidence records and returns exact scoped observation and retained audit counts separately. The comparison table pages at most 50 rows per response. Source counts are limited to the leading 20 safe labels and batch examples to eight per side. The report marks truncated evidence windows and leaves confirmed removals outside its comparison semantics.

## Analytics and freshness boundaries

Analytics aggregates scoped observations, reported status families, age categories, retained import decisions and source labels. The assessment distribution is an explicit cross-assessment aggregate. The scope, evidence and validation metrics for the selected assessment bear its own pinned binding. Default age thresholds are 30 and 90 days. Date filtering uses inclusive UTC days. One supplied bound creates a 90-day window. An unfiltered trend covers a 90-day interval ending on the latest retained activity date. Explicit ranges can span up to 366 days.

Freshness records are paginated. Asset totals and observation-based rules use the same bounded inventory window as Phase 13. The report shows when this window, the trend window or the assessment distribution is incomplete. Audit decisions can describe rejected records and duplicate attempts while their original inputs remain unavailable. Some legacy evidence has no batch association. Rule outputs provide an observation or audit reference where one is recorded.

## Verification

The production loopback browser smoke opened Advanced analytics, changed its freshness threshold, selected a second historical assessment, and rendered the comparison table. The fixture included two revisions of the same rules and a third assessment. The smoke also checked the prior overview, audit, evidence, CSV exports and asset graph. It used disposable SQLite data and left the database bytes unchanged.

The dashboard passed 72 Vitest checks across 11 files and seven Edge Playwright checks in 21.6 seconds. The advanced views passed browser checks at 390 and 1440 pixels. TypeScript and the production Vite build passed. Playwright reported a terminal color-setting warning. Ruff and pip dependency validation passed.

The complete Python suite passed 340 tests in 57.22 seconds with the production browser smoke enabled. Eight new API tests cover the analytics and comparison calculations, incompatible scope, UTC offset and malformed timestamp cases, exact totals above the review window, batch provenance, stable rule output, read-only bytes, and invalid requests. Pytest reported one Starlette test-client deprecation warning. Synthetic browser captures are in `results/phase14-screenshots`.

## Performance

The local benchmark generates 10,000 hostname and HTTP records across two synthetic assessments, with 180 distinct UTC observation dates per assessment. It measures ten warm in-process ASGI requests per projection and verifies the SQLite SHA-256 afterward. Times include request validation, SQL reads, projection and JSON serialization. They exclude browser rendering and socket overhead. The reproducible script is `results/benchmark_phase14.py`.

| Projection | Median | Response size |
| --- | ---: | ---: |
| Advanced analytics, freshness page of 25 | 197.16 ms | 33,533 bytes |
| Historical observations, page of 25 | 264.87 ms | 25,079 bytes |
| Historical relationships, page of 25 | 277.04 ms | 25,682 bytes |

The analytics response marked the asset and quality windows truncated. Historical comparison reviewed up to 1,000 records per assessment. The SQLite SHA-256 was unchanged.

## Follow-up verification

A review of the pushed Phase 14 found that a finding could cite a hostname outside the Evidence Explorer's default lookup window. Findings now carry the scoped observation context needed to narrow that lookup, and batch references open a batch-filtered evidence view. HTTP and port trend buckets distinguish a known zero on a recorded day from unavailable data. The analyst summary includes an explicit historical comparison selector and reports the comparison scope and evidence-window limits inline.

The follow-up passed 340 Python tests including the production browser smoke, 74 frontend unit tests, seven Edge Playwright tests, TypeScript, and the production build. The older-reference regression uses a fixture with over 1,000 newer observations. The browser smoke exercises the inline comparison against a disposable SQLite database.
