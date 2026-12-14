# Phase 13 audit

Inspection started at `27acd48` on `phase-10-assessment-reporting` with Phase 12 changes in the working tree. Phase 12’s graph derived relationships in the browser from 75 recent evidence records. Phase 13 extends the existing graph route and reuses the scope rules, accepted hostname provenance, HTTP, TCP port, and directory observations, import batches, audit projections, and original Evidence Explorer. It adds three scoped GET routes. The database schema, importers, and runtime dependencies stay on their existing versions. [API contract](DASHBOARD_API.md)

## Behavior and limits

- The inventory shows stable IDs, approved domain, hostname, literal address, URL, port and directory-path assets, with observation counts, retained source labels, validation status and times. Each page uses the same inventory window as the graph. Search, validation and relationship controls filter that window. Source, date and batch filters apply before the window is selected.
- The graph supports panning, dragging, zoom, fit, reset, filters, expansion, relationship highlighting, and SVG export. The drawer shows provenance, batch audit and evidence links. The history view compares explicitly selected assessments and links one-sided relationship examples to their evidence.
- Socket and DNS input values used by the HTTP importer are absent from storage. The projections show literal IP targets when retained. Hostname-to-IP edges require a persisted pair and are unavailable in the current model. Redacted paths remain evidence without becoming named assets.
- Scoped source and date filters apply before evidence window paging. Each window considers up to 1,000 rows and 100 approved domains, including on each side of a comparison. Graph pages render at most 40 assets and return at most 100 relationship projections. Details and comparison examples are bounded to 30 per list. A one-sided comparison describes retained observations within those windows. Confirmed removals are unavailable.
- Rule-based insights show lack of observations, no imported HTTP in the window, unknown or differing port states, old observations, and single-source relationships. Where a record is available, the insight links to it. Results describe evidence coverage and reported states.

## Performance measurement

On Windows, a disposable SQLite fixture held 1,107 evidence rows in the selected assessment. The projection read 1,000 rows and marked the result truncated. Ten warm in-process ASGI calls per route produced the following medians. These measurements exclude rendering and socket latency. The database SHA-256 was unchanged.

| Operation | Median | Response bytes |
| --- | ---: | ---: |
| Inventory and graph with 40 assets | 119.57 ms | 40,423 |
| Expanded domain with 40 assets | 148.19 ms | 40,423 |
| Domain details with 30 relationship previews | 140.53 ms | 42,675 |

## Verification

Focused API tests passed for extraction, canonical deduplication, pinned scope and assessment isolation, batch provenance, exact and partial filters, unsupported address links, conflicting port states, relationship history, evidence lookup, response caps, GET-only behavior, and unchanged SQLite bytes.

The full Python suite passed 332 tests on Windows, including a production browser smoke against a real loopback API and disposable SQLite database. The smoke opened the asset drawer and followed a scoped link to its single retained evidence record. Pytest emitted one Starlette test-client deprecation warning. Ruff lint, formatting for 78 files, and pip dependency checks passed.

The dashboard passed 68 unit tests in 10 files, TypeScript, the production build, and five Edge Playwright tests in 19.4 seconds. The new workflow on both mobile and desktop covers asset filtering, keyboard details, layout fit, SVG download, and rendering linked nodes. Playwright emitted a terminal color-setting warning. Desktop and mobile screenshots are in `results/phase13-screenshots`.
