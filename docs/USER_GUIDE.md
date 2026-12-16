# AutoRecon user guide

## Install on Windows

1. Install Python 3.12.
2. Create an environment:

   ```powershell
   py -3.12 -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -U pip
   .\.venv\Scripts\python.exe -m pip install -e ".[dashboard]"
   ```

3. Verify:

   ```powershell
   .\.venv\Scripts\autorecon.exe --version
   .\.venv\Scripts\autorecon.exe config validate
   ```

Frontend setup:

```powershell
npm.cmd --prefix dashboard ci
npm.cmd --prefix dashboard run build
```

## Configuration

Use `config show` and `config validate`. CLI options override environment variables and YAML. The effective settings path and custom text are redacted in command output.

## Authorized workflow

1. Migrate or create a local SQLite database.
2. Create an approved scope revision and open an assessment.
3. Supply evidence files already collected outside AutoRecon.
4. Use dry-run imports before committing.
5. Review findings, notes, tasks, reports, and event history.
6. Create backups and verify restored databases.

AutoRecon requires explicit acknowledgement and an active pinned approval for evidence imports.

## CLI quick reference

- `autorecon tools`: fixed version checks only.
- `autorecon subdomains`: validate/import hostname lists.
- `autorecon hosts`: import supplied HTTP observations.
- `autorecon ports import`: import supplied TCP port observations.
- `autorecon directories import`: import supplied directory observations.
- `autorecon db`: status, verify, migrate, backup, restore, history, imports, transition, cleanup.
- `autorecon report`: preview, generate, and verify reports.

## Evidence rules

Evidence files are bounded. Rejected rows are not stored with raw payloads. All commits recheck the assessment's pinned scope and approval window.

## Dashboard

Start the API and frontend only on loopback:

```powershell
.\.venv\Scripts\python.exe -m autorecon.dashboard_api --database "C:\path\to\assessment.sqlite3" --frontend-origin http://127.0.0.1:4173
npm.cmd --prefix dashboard run preview
```

Open `http://127.0.0.1:4173`.

## Limitations

- No live target probing or reconnaissance.
- Tool integration is detection, version-checking, and offline normalization.
- The dashboard is read-only.
- Reports, backups, and database files may contain sensitive evidence and require filesystem access controls.
