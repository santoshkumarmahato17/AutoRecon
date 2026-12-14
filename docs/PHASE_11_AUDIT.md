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

## Candidate hardening and packaging

The candidate rejects mapped network drives through the shared local path resolver, bounds YAML
configuration reads at 64 KiB, and limits optional tool discovery to absolute, local PATH entries.
Windows tool checks require an executable file. SQLite write connections keep foreign-key
enforcement and disable trusted schema features. Report bundle paths use the same local resolver.
Evidence inputs retain their size and record caps. The reporting tests exercise cross-assessment
isolation, injected HTML, spreadsheet formula prefixes, corrupted artifact hashes, and PDF
rendering errors. The local dashboard's SQL authorizer remains an independent read-only control.

Built from the tracked tree at `27acd48` using Python 3.12.10 and setuptools 84.2.1 on Windows 11
AMD64. The Python wheel contains 64 entries, including the console entry point and backend
modules. The sdist contains 177 files, including the operator guide, security and contributor
information, frontend source, and npm lockfile. Archive inspection excluded databases, private
keys, environment files, caches, untracked notes, and local assessment artifacts. The dashboard
frontend still needs a separate local npm build.

| Artifact | SHA-256 |
| --- | --- |
| `autorecon-0.1.0-py3-none-any.whl` | `92b26563571d98f77e231b81f16a52487785b472bc519b6f0fda30ae8c577198` |
| `autorecon-0.1.0.tar.gz` | `d72323749ed791d77e871986d7ee94192b0b9c2e6e91d811e2fbb226bd7dac15` |

The local artifacts and `SHA256SUMS.txt` are in `results/phase11-rc-27acd48/dist`. These are
checksums for the captured build. Independent rebuilds and fresh dependency resolution can differ.

## Clean Windows installation

Installed the wheel with the `dashboard` extra into a fresh virtual environment. From outside
the source checkout, the installed CLI passed help, version, first-run directory creation, config
validation, optional tool inventory, and imports and dry runs for all four evidence categories.
The smoke test used synthetic data and verified unchanged database bytes after each dry run.
Migration, schema verification, import history, all report formats, report hash verification,
backup, restore, and restored observation counts passed. `pip check` passed. The installed
dashboard module's help documented IPv4 loopback. The smoke subprocess explicitly used UTF-8
encoding for captured Windows CLI text.

The archived Phase 11 source passed 49 focused regression tests for filesystem handling,
configuration, optional tool subprocesses, database maintenance, and reports. A separate
installed dashboard ASGI smoke check accepted the configured exact Origin and denied a foreign
Origin, Host, and client address. It also confirmed the write method and OpenAPI routes are
unavailable and verified unchanged SQLite bytes.

## Dependency review

The runtime has seven direct requirements, with FastAPI and Uvicorn added by the dashboard extra.
The clean environment resolved 30 direct and transitive public dependencies. `pip-audit` found
zero known advisories for those exact installed versions. `npm audit --package-lock-only` found
zero known advisories across 299 lockfile package entries, including development dependencies.
These advisory checks describe the tested dependency sets. Application source, tool binaries,
and future package resolutions are outside those advisory results.

Python dependency ranges remain compatible-version constraints. The local verification folder
contains the exact installed dependency snapshot and audit results. To update dependencies,
resolve the candidate in a fresh environment, rerun `pip check`, both advisory checks, the
installed smoke test, and the regression suites. Review dashboard lockfile changes before
rebuilding. Use the lockfile to reproduce the dashboard dependency tree.

## Performance

Measured with the installed Windows wheel, a migrated SQLite database with 50 synthetic
assessments, and a queue size of eight. Each import timing is the median of five runs. Python
allocations were traced on separate runs and exclude SQLite and OS allocations. Directory
evidence remained in the same order across worker counts.

| Synthetic input | One worker | Four workers | Python peak, one / four workers |
| --- | ---: | ---: | ---: |
| 25 rows, 6,450 bytes | 13.68 ms | 19.96 ms | 39.4 / 73.5 KiB |
| 1,000 rows, 258,000 bytes | 187.16 ms | 392.75 ms | 47.9 / 86.7 KiB |

| Operation | 25 rows | 1,000 rows |
| --- | ---: | ---: |
| Assessment history page of 50 | 1.79 ms | 1.87 ms |
| SQLite verification | 2.56 ms | 10.30 ms |
| Dashboard overview, in-process ASGI | 4.70 ms | 7.90 ms |
| Collect, render, and verify all four report formats | 443.80 ms | — |

History and verification are medians of five measurements, dashboard overview uses ten warm
requests without socket overhead, and the report median uses three measurements. The read-only
measurements preserved the database hashes. Four workers were slower for these workloads, so
the one-worker default remains appropriate. The local measurement script is
`results/phase11-rc-27acd48/benchmark_release.py`. The tracked
`scripts/benchmark_offline_evidence.py` also reproduces the sequential and concurrent import
comparison on a synthetic dataset.

## Platform and remaining risks

The candidate was exercised on Windows 11 AMD64 with CPython 3.12.10. The frontend toolchain
used Node 24.20.0 and npm 11.19.0. Linux and macOS installation and runtime behavior remain
unverified. Keep backups and report bundles on a protected local filesystem. Use only trusted
optional tool executables and provide a verified recovery location before overwriting a database.
Project licensing remains unconfirmed. A public distribution decision needs explicit owner
approval and an applicable license.

## Integrated branch verification

The later Phase 12 working tree passed 330 Python tests on Windows, including the opt-in
local browser test against the running ASGI server. Pytest emitted one deprecation warning
from Starlette's test client. The integrated dashboard passed 68 unit tests and 5 Playwright
tests, along with TypeScript and the production build. The release archives above remain
bound to `27acd48`. [Phase 12 audit](PHASE_12_AUDIT.md)
