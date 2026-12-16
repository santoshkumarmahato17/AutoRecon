# AutoRecon 1.0.0-rc.1 release notes

## Summary

This release candidate preserves AutoRecon's offline, scope-governed evidence workflow and prepares a consistent release package.

## Verified capabilities

- Immutable scope revisions and pinned assessment revisions.
- Active approval-window checks.
- Offline hostname, HTTP, TCP port, directory, and supplied tool-output evidence imports.
- Transactional SQLite evidence storage and audit events.
- JSON, CSV, HTML, and PDF report generation with integrity manifests.
- Loopback-only, GET-only, read-only dashboard.
- SQLite migration, integrity verification, backup, and restore.
- Shared event journal and notification lifecycle.

## Candidate limitations

- Live Nmap, Subfinder, and HTTPX execution is not implemented.
- Live DNS rebinding and connection-time enforcement are unsupported.
- Operator identity is a local assertion.
- No database-at-rest encryption or external audit anchoring is provided.
- No signed Windows installer or signed release artifacts are provided.
- Stable `1.0.0` is not promoted until remaining release gates are accepted.

## Compatibility

- Verified Python runtime: 3.12.10.
- Verified frontend runtime: Node.js 22.
- Verified browser smoke: Chromium.
- Windows is the packaging validation target.

## Local artifacts

- `dist/autorecon-1.0.0rc1-py3-none-any.whl`
- `dist/autorecon-1.0.0rc1.tar.gz`
- `dist/SHA256SUMS.txt`

Verified wheel installation and disposable database migration/verification passed in a separate Python 3.12.10 environment.
