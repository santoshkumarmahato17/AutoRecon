# Phase 11 release readiness audit

## Starting inventory

The review started at `2ca640e` on `phase-10-assessment-reporting`. The branch already contained Phases 9 and 10. The working tree had four unrelated untracked entries. The local branch had no release tag.

| Area | Implemented at the start of Phase 11 | Release boundary or gap |
| --- | --- | --- |
| CLI and configuration | Typer console and module entry points. YAML and environment configuration with sanitized errors. | The README still described some implemented commands as placeholders. Assessment approval and opening use the Python API. |
| Evidence and authorization | Offline hostname, HTTP, TCP port, and directory imports use immutable pinned scopes and bounded, ordered processing. Closed assessments reject evidence writes. | Scope approval and input validation do not independently verify reported evidence. Live scanning and transport enforcement remain outside this candidate. |
| Storage | SQLite schema migration, lifecycle, import history, verification, explicit retention, snapshot backup, guarded restore, and assessment isolation. | Maintenance requires a supported rollback-journal database and a local filesystem that supports safe publication. |
| Reporting | One owner-authorized snapshot generates JSON, CSV, HTML, and text-native PDF. A manifest binds artifact hashes. | Vulnerability severity stays unclassified. PDF displays glyphs outside the bundled font as Unicode code points. A manifest does not authenticate the source. |
| Dashboard | The FastAPI and Vite servers bind to IPv4 loopback. The API opens the database read-only. Browser CSV export is available for supported views. | Intended for a trusted local workstation. The frontend requires its own npm build. |
| Packaging | `pyproject.toml` defines the version source, Python requirement, dependencies, and console entry point. The dashboard has an npm lockfile. | Clean wheel and source builds, archive contents, and installation needed fresh verification. Python dependency ranges allow compatible versions. |
| Release assets | Prior phases document implementation and their test results. | Release guidance, changelog, contributor guidance, and security reporting guidance were missing. No project license was confirmed. |

The inventory is based on the checked-in CLI registration, scope and evidence repositories, SQLite maintenance, reporting implementation, dashboard configuration, and project documentation. Earlier verification results are retained in the [phase audits](DEVELOPMENT_ROADMAP.md).

## Security review boundaries

- Assessment binding, operator ownership, approval windows, and exclusions are checked in the offline data workflows. Local operator UUIDs do not authenticate an OS user. Filesystem permissions are the boundary around the database, its backups, and report bundles.
- The dashboard serves a local read-only projection. It requires the configured exact frontend origin and uses SQLite URI read-only mode, query-only mode, and an authorizer. A shared workstation or untrusted local process remains outside that trust model.
- Report projection and output escape untrusted evidence. Keep reports and their manifests protected. A checksum verifies data against the compared digest. It does not establish authenticity.
- The tool inventory command explicitly runs supported local executables to read versions. Evidence imports and report generation process supplied local data. Review the [scope security model](SECURITY.md) and [dashboard security design](DASHBOARD_SECURITY.md).
