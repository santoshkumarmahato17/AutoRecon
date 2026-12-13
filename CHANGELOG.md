# Changelog

## 0.1.0 release candidate

- Added versioned SQLite assessment storage with migration, integrity checks, snapshot backup, and guarded restore.
- Added offline imports for hostname, HTTP, TCP port, and directory evidence. Imports retain provenance and the recorded scope revision.
- Added assessment lifecycle, owner-scoped history, batch fingerprints, and audited cleanup.
- Added JSON, CSV, HTML, and PDF report bundles with local integrity manifests.
- Added a read-only, loopback dashboard for assessment overview, hostnames, HTTP observations, and audit evidence.
- Documented Windows installation, release checks, and operational boundaries. See the [release notes](docs/RELEASE_NOTES.md) for what this candidate covers.
