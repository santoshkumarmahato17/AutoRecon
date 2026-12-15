# AutoRecon operator guide

## Install on Windows

Use Python 3.12 and a virtual environment in a directory you control. For a checked-out source tree, run the following from the repository root.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\autorecon.exe --version
.\.venv\Scripts\autorecon.exe config validate
```

To install a verified release wheel, pass its full filename to `python -m pip install` instead of `.`. Compare `Get-FileHash -Algorithm SHA256 -LiteralPath $wheelPath` against the checksum supplied with the candidate. The Python package supports the CLI and reporting. For the optional dashboard API, install the `dashboard` extra, for example `pip install '.[dashboard]'` from source. The frontend uses its own npm dependencies and source tree. See the [local dashboard instructions](../README.md#local-assessment-dashboard).

The examples below use `autorecon` from an activated virtual environment. You can substitute `.\.venv\Scripts\autorecon.exe`. Before creating a database or writing reports, select a trusted local working directory. Running `autorecon` without arguments displays setup status and initializes the configured log and result directories.

## Configuration

Command-local settings take precedence over root CLI options, recognized `AUTORECON_*` values, YAML, and built-in defaults. Select a local YAML file with `--config` or `AUTORECON_CONFIG`. Relative paths are resolved from the working directory. A source checkout provides [example defaults](../config/default.yaml). The installed application also works with built-in defaults. `autorecon config show` redacts custom text and paths, and `autorecon config validate` previews configuration and directories without creating files.

The default log path is `logs/autorecon.log`, and local results default to `results`. Evidence processing defaults to one worker with bounded input and queued work. See the [worker limits](PHASE_8_AUDIT.md#limits-and-configuration). The `tools` command checks local Subfinder, ProjectDiscovery HTTPX, and Nmap executables for their versions. Those executables are optional for supplied-evidence workflows.

## Database setup and maintenance

`db migrate` initializes a new database or explicitly upgrades a compatible existing database. Use `db status` to check compatibility and `db verify` for SQLite integrity and assessment references. For a migration of existing assessment data, keep a verified backup before proceeding.

```powershell
autorecon db status --scope-db .\assessment.sqlite3
autorecon db verify --scope-db .\assessment.sqlite3
autorecon db backup --scope-db .\assessment.sqlite3 --destination .\assessment-backup.sqlite3
autorecon db migrate --scope-db .\assessment.sqlite3
autorecon db restore --backup .\assessment-backup.sqlite3 --scope-db .\restored.sqlite3
```

For a new database, start with `db migrate`. Creating the file does not approve scope or open an assessment. Use `ScopeReview.approve` and `ScopeReview.open_assessment` from the [Python API](API_DESIGN.md#offline-scope-review) with the recorded operator and authorization details. Use the resulting UUIDs in subsequent commands. Reporting remains available to an assessment's owner after closure. Backup destinations must be new paths. Restore to a separate path when checking recovery. Replacing an existing database requires `--confirm`, and AutoRecon retains a verified pre-restore copy. See the [database management audit](PHASE_9_AUDIT.md#local-database-commands).

## CLI reference

| Command | Behavior |
| --- | --- |
| `autorecon --help`, `autorecon --version` | List options or display the installed version. |
| `config show`, `config validate`, `tools` | Inspect effective configuration or local executable versions. |
| `scan --target example.test --dry-run` | Check target syntax, configuration, and output path locally. |
| `subdomains`, `hosts` | Import supplied hostname or HTTP observations for an approved assessment. |
| `ports`, `directories` | Validate target syntax. Use the `import` subcommands for supplied TCP port and path evidence. |
| `db status`, `verify`, `migrate`, `backup`, `restore` | Inspect and maintain a local SQLite database. |
| `db history`, `imports`, `transition`, `cleanup` | Read owner-scoped history, change lifecycle state, or preview audit retention. Cleanup execution requires explicit confirmation. |
| `report preview`, `generate`, `verify` | Preview an assessment, write a new local bundle, or check its manifest. |

Commands below use `$assessmentId` for the approved assessment UUID. Use UTF-8 input files. HTTP records refer to a hostname already accepted for the same assessment.

```powershell
autorecon subdomains --target example.test --scope-db .\assessment.sqlite3 --assessment-id $assessmentId --authorized --input .\hostnames.txt --source inventory --dry-run
autorecon hosts --target example.test --scope-db .\assessment.sqlite3 --assessment-id $assessmentId --authorized --input .\observations.jsonl --source inventory --dry-run
autorecon ports import --scope-db .\assessment.sqlite3 --assessment-id $assessmentId --authorized --input .\ports.jsonl --dry-run
autorecon directories import --scope-db .\assessment.sqlite3 --assessment-id $assessmentId --authorized --input .\paths.jsonl --dry-run
```

Hostname and HTTP dry runs check consent, assessment scope, and file paths. Port and directory dry runs also parse supplied records and show validation decisions. Remove `--dry-run` to perform the intended import. Files are capped at 1 MiB. Hostname inputs have a 10,000-row ceiling, and HTTP, port, and directory inputs have a 1,000-row ceiling. Configuration can impose lower input bounds. See the schemas for [HTTP](API_DESIGN.md#offline-scope-review), [port](PHASE_6B_AUDIT.md), and [directory](PHASE_7_AUDIT.md) evidence.

## Reports

Use the existing assessment UUID and recorded operator UUID. `report generate` requires an existing output directory and produces a distinct bundle for every invocation.

```powershell
autorecon report preview --scope-db .\assessment.sqlite3 --assessment-id $assessmentId --operator-id $operatorId --authorized
autorecon report generate --scope-db .\assessment.sqlite3 --assessment-id $assessmentId --operator-id $operatorId --output-dir .\results --format all --authorized
autorecon report verify --report-dir $reportFolder
```

Set `$reportFolder` to the printed bundle path. Available formats are JSON, CSV, HTML, and PDF. The local manifest records report and artifact digests. Protect the manifest separately when it is used for tamper evidence. See the [reporting guide](PHASE_10_AUDIT.md) for content and redaction rules.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `autorecon` command missing | Activate the environment, or run `.\.venv\Scripts\python.exe -m autorecon --help`. |
| Configuration rejected | Run `autorecon config validate`; use a readable local YAML file and the documented `AUTORECON_*` names. |
| Authorization or scope rejected | Check the recorded IDs, approval expiry, assessment state, pinned revision, and target or origin. |
| Database unavailable or incompatible | Check the local path and use `db status` or `db verify` on a supported rollback-journal database. Keep the original before migrating or restoring. |
| Report generation or verification failed | Check the local directory and report format. Keep each bundle beside its own manifest. Reinstall dependencies in the virtual environment if a renderer is missing. |
| Dashboard unavailable | Check the local API health endpoint, exact frontend origin, and the [dashboard troubleshooting table](../README.md#troubleshoot-startup). |

Exit code `0` means success, `1` means an operational failure, and `2` means invalid input or configuration. Some evidence imports return `2` when any row is rejected, even when other rows were accepted. Code `3` indicates a reserved operation. `autorecon --debug <command>` adds diagnostic categories and code locations.
## Shared events and tool evidence

Set AUTORECON_EVENT_DB to enable the shared journal. Use autorecon notifications --help for lifecycle commands and autorecon tool-evidence --help for supplied tool-output normalization. [Notification lifecycle](NOTIFICATION_LIFECYCLE.md) · [Offline adapter guide](EXTERNAL_TOOL_INTEGRATION.md)
