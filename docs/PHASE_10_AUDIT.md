# Phase 10 reporting and export

## Initial capability inventory

| Area | Starting capability | Reporting gap |
| --- | --- | --- |
| CLI | `report --scan-id` validates syntax and reserves older format names. | No assessment snapshot or report files. |
| Storage | Phase 9 records ownership, pinned scope, lifecycle, four evidence types, batches, and audit decisions. | No single read transaction across report sections. |
| Dashboard | Localhost read-only inspection with paginated, spreadsheet-safe CSV exports for its existing views. | No executive report, PDF, or CLI bundle. The dashboard CSV remains a separate view export. |
| Risk | Stored classifications describe reported evidence, including HTTP outcomes and directory status groups. | Evidence alone supplies no vulnerability severity. |

## Architecture and access

The CLI takes a local scope database, assessment UUID, recorded operator UUID, and explicit
authorization. Phase 9 ownership validation and a single read transaction bind every section
to one assessment and its pinned scope revision. Closed and archived assessments can be read by
their operator. Export rendering starts after SQLite closes the read transaction. The transaction
can delay a rollback-journal writer's commit while collection is in progress. Reporting applies
no SQLite migrations or evidence updates. The dashboard keeps its existing CSV export and API.

The version 1 snapshot covers assessment lifecycle, approved scope and exclusions, summary
counts, hostname, HTTP, port, and directory evidence, import batches, audit decisions, and
methodology. Legacy databases can report stored evidence without version 1 batch linkage.
Rows use deterministic storage order and nullable fields where a source lacks metadata. To
keep exports bounded, a section with more than 25,000 rows fails with a sanitized error.

## Classification and coverage

Every vulnerability severity is **Unclassified**. The report carries forward stored HTTP,
port, and directory classifications without deriving a CVE, weakness, likelihood, or impact.
A reported open port counts as a supplied observation. An empty category indicates that the
snapshot contains no evidence for it. Coverage counts describe imported records, not tests
performed. The executive summary shows those counts, unavailable categories, reported responses,
reported open ports, and import rejections.

## Formats and integrity

| Format | Artifact |
| --- | --- |
| JSON | `report.json` with stable snapshot keys, report metadata, and provenance. |
| CSV | Assessment summary, hostnames, HTTP, ports, directories, and import history as separate UTF-8 CSVs. |
| HTML | Self-contained responsive report with a print layout and escaped text. |
| PDF | Text-native cover, section guide, page numbers, and tables with repeating headers. |

PDF uses a bundled ReportLab font. Characters outside the font's coverage remain readable as
Unicode code points. JSON, CSV, and HTML retain Unicode text. [ReportLab PDF library](https://pypi.org/project/reportlab/)

Each generation creates a unique folder with a local manifest containing the export format,
software version, generation time, assessment and scope identifiers, schema version, evidence
counts, batch IDs, snapshot SHA-256, and SHA-256 for each artifact. The snapshot digest covers
UTF-8 JSON with sorted keys, compact separators, and no generation-time metadata. The verifier
checks exact artifact bytes against the manifest and recomputes the snapshot digest when JSON is
present. Protect the manifest separately when independent tamper evidence is required. The hashes
establish consistency with the manifest, not source authenticity or truth. A later report can
reflect changed evidence and is published separately. There is no SQLite report-history table.

## Security and usage

The report projects authorized, bounded evidence fields. Raw HTTP titles, server text,
requests, credentials, and local paths are excluded. URL credentials, queries, fragments, and
recognizable credential-bearing path segments are omitted or redacted. Treat approved targets,
non-redacted paths, and provenance labels as sensitive assessment content. CSV quotes every cell
and prefixes formula-like and leading tab, CR, or LF values with an apostrophe. HTML uses
autoescaping and a restrictive content security policy. PDF escapes markup before rendering.
The verifier accepts only fixed artifact names within the bundle. Reporting creates no live
requests and uses no external process to render files.

Set `$assessmentId` and `$operatorId` to the UUIDs for an assessment and its recorded operator.

```powershell
autorecon report preview --scope-db .\assessment.sqlite3 --assessment-id $assessmentId --operator-id $operatorId --authorized
autorecon report generate --scope-db .\assessment.sqlite3 --assessment-id $assessmentId --operator-id $operatorId --output-dir .\results --format all --authorized
autorecon report verify --report-dir .\results\YOUR_REPORT_FOLDER
```

Optional `--classification` selects Public, Internal, Confidential, or Restricted.
The legacy `report --scan-id` syntax continues to validate legacy requests.

## Verification

Windows verification passed 328 Python tests, 59 dashboard unit tests, and three Edge
Playwright tests. Ruff lint and formatting, `pip check`, TypeScript, the production build,
CLI help and version, and Git diff checks passed. A synthetic six-page PDF retained all
expected sections. The matching HTML passed a 390px viewport and print smoke check in Edge
without requesting external resources. The installed CLI verified the sample manifest.
Pytest emitted a Starlette test-client deprecation warning. Node emitted a color-setting warning.
