# Phase 15 audit

Work began from `424f49b` on `phase-10-assessment-reporting`. Inspection covered the Phase 10 owner-authorized reporting CLI, safe renderers and artifact verifier, Phase 12 dashboard visualization, Phase 13 asset and evidence projections, and Phase 14 UTC analytics and comparisons. The Phase 10 and 14 baseline passed 14 targeted reporting and API tests on disposable data before integration.

## Architecture and security

The report builder reuses the selected assessment, pinned scope, existing read-only SQLite connection and redacted projections. A comparison reads both assessments in the same transaction. Report rendering receives a completed snapshot after the transaction closes. Desktop and mobile browsers stay on loopback. The report API accepts validated settings and returns fixed filenames without selecting an output path or exposing raw input and private scope metadata.

Reports record parameters, scope, generated time and a canonical snapshot digest. A preview can pin the expected digest for an export. The generated manifest includes the artifact hash. The dashboard verifies user-selected files in the browser, while the CLI verifier checks the supplied directory and its fixed files. The database schema and runtime dependencies are unchanged.

## Report coverage

Reports retain the limitations of their underlying sources. The historical report highlights scope and evidence-window differences. Asset and relationship examples use recorded or approved scope context, and intelligence rules describe reviewable data and coverage. A separate import record or current network state may be unavailable. The evidence inventory supports pages, while other reports bound displayed examples and retain exact aggregate values where available.

The five presets cover executive, technical, inventory, historical comparison, and data-quality reports. All support JSON, spreadsheet-safe CSV, print-oriented HTML, and PDF. Evidence rules reuse retained freshness, rejection, duplicate, conflict, and batch signals, and add evidence-backed review prompts for incomplete hostname coverage and single-source relationships. The current schema retains literal IP targets and omits hostname-to-IP pairs where the input validation used addresses without persisting them.

The API bounds inventory pages to 100 records and canonical snapshots to 2 MiB. An export can contain up to 4 MiB of rendered bytes. The browser uses 25-record inventory pages and keeps metadata for the last 12 exports in the current tab. Saved manifests can be verified independently of that tab. CLI generation retains its original bundle format. CLI verification also accepts the new single-artifact report folder.
