# AutoRecon project status

Phase 2 is implemented and verified on Windows with Python 3.12.10. The repo uses an editable installation into `.venv` and defines dependency ranges in `pyproject.toml`. Phase 1 was published on `main` as commit `417f4ee`.

Both entry points use the same Typer application. The root command shows a Rich startup screen and prepares local directories. The `tools` command uses the existing version checker. The `config` group uses the existing YAML loader and Pydantic settings. CLI settings take precedence over environment settings and YAML, and custom free-text and path settings are redacted in the configuration table.

The assessment commands perform offline argument validation. `scan --dry-run` returns success after preflight. Scan execution, history, and report generation return exit code 3 for unavailable operations. The release-candidate package version is `1.0.0rc1` (PEP 440; `1.0.0-rc.1` in SemVer-facing documentation).

All 64 offline tests passed, with zero failures. Ruff lint and formatting checks and `pip check` passed. Subfinder, ProjectDiscovery HTTPX, and Nmap were missing on this machine. Version-check success and failure paths are covered with mocks.

Recovered the nine Phase 0 documents and preserved phases 0 through 11 in the [roadmap](docs/DEVELOPMENT_ROADMAP.md). Phase 3 has an offline scope review library with SQLite approval revisions, pinned assessments, DNS and peer evidence checks, redirect review, and explicit audit cleanup. The latest verification passed 113 offline tests. DNS failure and timeout have distinct audit codes, and offline peer review can require an exact selected address. Live DNS, network transport, proxy support, and connection reuse remain unsupported. The [security requirements](docs/SECURITY.md) record these limits and the remaining revocation decision.

Linux verification and checks with installed external binaries remain pending.

The hostname evidence import accepts a local UTF-8 file for an existing assessment. It checks every hostname against the pinned revision and the requested base, then commits accepted records and redacted audit decisions together. All 119 offline tests passed, and the installed CLI passed dry-run and import smoke tests. The Subfinder version check remains separate and automated discovery is unavailable.

The HTTP evidence importer accepts local JSON Lines for hostnames already accepted in the same assessment. It reviews reported outcomes and supplied scope, DNS, peer, and redirect evidence, and appends evidence and redacted audit decisions. All 137 offline tests passed. ProjectDiscovery HTTPX remains a version check. Live detection, connection-time verification, and request concurrency remain unavailable.
