# Contributing to AutoRecon

Use Python 3.12 and Node.js 22 or a project-supported Node release.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev,dashboard]"
npm.cmd --prefix dashboard ci
```

## Required checks

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check autorecon tests scripts
.\.venv\Scripts\python.exe -m ruff format --check autorecon tests scripts
.\.venv\Scripts\python.exe -m pip check
npm.cmd --prefix dashboard run typecheck
npm.cmd --prefix dashboard test -- --run
npm.cmd --prefix dashboard run build
npm.cmd --prefix dashboard run test:browser
```

Keep real evidence, credentials, databases, logs, reports, and local environment files out of Git. Add synthetic fixtures and disposable databases for tests. Preserve scope pinning, authorization checks, audit redaction, and read-only dashboard behavior.

Follow [SECURITY.md](../SECURITY.md) for vulnerability reports.
