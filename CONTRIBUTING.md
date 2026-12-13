# Contributing

Use Python 3.12 in a repository-local virtual environment. The optional dashboard requires a compatible Node.js version as declared in [dashboard/package.json](dashboard/package.json).

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check autorecon tests scripts
.\.venv\Scripts\python.exe -m ruff format --check autorecon tests scripts
.\.venv\Scripts\python.exe -m pip check
```

For dashboard changes, use `npm.cmd --prefix dashboard ci`, `npm.cmd --prefix dashboard run test`, and `npm.cmd --prefix dashboard run build`. See the [test plan](docs/TESTING.md) and [dashboard release checklist](docs/DASHBOARD_TASKS.md#d9-release-checklist) for local browser checks.

Keep fixtures synthetic and databases disposable. Include expected behavior and test results with a proposed change. Keep assessment imports and reports offline. Preserve scope checks, serialized writes, and read-only dashboard requests. Follow the [engineering rules](docs/RULES.md).

Update dependencies one at a time when practical. Review the Python requirement range or npm lockfile diff, then repeat dependency checks, the affected tests, and clean installation for packaging changes. Keep real evidence, local settings with secrets, caches, logs, and generated release files out of Git. For a security-sensitive report, follow [SECURITY.md](SECURITY.md).
