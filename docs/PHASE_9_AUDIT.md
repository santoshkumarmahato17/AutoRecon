# Phase 9 database management and assessment history

Baseline `dee2156` on `phase-8-offline-evidence-concurrency`.

## Initial capability inventory

| Area | Starting capability | Gap |
| --- | --- | --- |
| Assessments | UUIDs bind to pinned, operator-owned scope revisions. Opening an assessment creates an authorization audit event. | Lifecycle transitions and paginated history. |
| Evidence | Hostname, HTTP, port, and directory evidence retain assessment ownership, source labels, timestamps, and their existing per-type provenance. | Import batch linkage and queryable batch summaries. |
| SQLite | Base tables use idempotent initialization. Port and directory tables are created transactionally on their first real import. SQLite foreign keys and serialized import transactions are already enabled in the scope repository. | Explicit schema version, migration controls, and database verification. |
| Audit | Sanitized decisions and explicit retention cleanup are transactional. | Policy-aware cleanup preview and lifecycle events. |
| Recovery | The dashboard opens compatible databases read-only on loopback. | Local snapshot backup and guarded restore. |

Phase 8 already separates bounded record processing from SQLite writes. Existing scope, import, and dashboard paths are the baseline for Phase 9.

## Local database commands

Use a local SQLite path you have authority to administer. These examples use disposable paths. See `autorecon db --help` for all commands.

```powershell
autorecon db status --scope-db .\assessment.sqlite3
autorecon db verify --scope-db .\assessment.sqlite3
autorecon db migrate --scope-db .\assessment.sqlite3
autorecon db backup --scope-db .\assessment.sqlite3 --destination .\assessment-backup.sqlite3
autorecon db restore --backup .\assessment-backup.sqlite3 --scope-db .\restored.sqlite3
```

### Migration and verification

The current schema is version 1. SQLite's `user_version` distinguishes version 0 legacy databases from migrated databases. An explicit migration creates a new database or upgrades the existing schema and preserves existing assessment IDs, scope revisions, and evidence. The schema changes, version change, and migration audit event share one transaction. Rerunning migration at the current version leaves it current. Read-only commands, import dry runs, and dashboard requests leave the schema alone. Older databases retain their existing import behavior until upgraded. Unsupported future versions are rejected instead of being downgraded.

Verification checks SQLite integrity, foreign keys, required constraints and indexes, and the immutable assessment binding trigger. It flags unfinished import batches and evidence or audit records linked to the wrong assessment or batch type. The scope repository enables foreign keys on writes. Assessment history queries use bounded pages and owner and assessment filters. History and administrative changes preserve Phase 8's serialized write strategy.

### Backup and recovery

Backups use the SQLite backup API to take a consistent snapshot. The command validates the snapshot and refuses an existing destination. Backups contain the database's sensitive evidence and should have the same filesystem protections. Leave the existing journal mode in place. Maintenance requires rollback-journal SQLite. Publishing a new database or backup requires a local filesystem that supports hard links so AutoRecon can publish the verified file without overwriting an existing destination.

Restoring to a new path needs no overwrite confirmation. Restoring over an existing file requires `--confirm` and creates a sibling pre-restore backup. Restore validates compatibility and integrity, protects the destination from concurrent access during the operation, and verifies the restored database. For a corrupt destination, restore the verified backup to a new path. A busy destination or invalid recovery copy results in an error. Test recovery with disposable files first.

## Assessment lifecycle and access

Opening an assessment creates its stable UUID, immutable scope binding, and authorization audit record. The existing scope operator is the assessment owner. An open assessment starts active. An active assessment can become completed or cancelled. Either state can advance to archived. Closing or archiving retains evidence and blocks new imports. Archived history remains available to the owner. Changing state does not change scope, extend an approval, or reopen an assessment. Operators can close an expired assessment because closure grants no target access.

History and lifecycle operations use the owner UUID and explicit `--authorized` acknowledgement. They enforce the assessment's existing ownership and binding. The local operator UUID is an asserted identity. Filesystem access controls protect the SQLite file from direct access.

```powershell
autorecon db history --scope-db .\assessment.sqlite3 --operator-id $operatorId --authorized
autorecon db imports --scope-db .\assessment.sqlite3 --operator-id $operatorId --assessment-id $assessmentId --authorized
autorecon db transition --scope-db .\assessment.sqlite3 --operator-id $operatorId --assessment-id $assessmentId --state completed --authorized
```

Set `$operatorId` and `$assessmentId` to the existing UUIDs. History uses `--limit` and `--offset`, with 50 rows by default and a maximum of 100. The owner sees archived assessments by default. Assessment creation time derives from the authorization audit when that entry is available. Existing version 0 assessment bindings can be inspected before migration. Lifecycle transitions and batch history require version 1.

## Import provenance and retries

Version 1 records each successful batch with its assessment and pinned revision, evidence type, import time, source context, accepted, rejected and duplicate counts, and sanitized rejection reasons. New observations and their audit records link to that batch. Pre-migration records keep their evidence and existing provenance without retroactive batch links. The database stores no evidence filenames for this purpose. Reported observations remain externally supplied evidence.

A batch fingerprint uses SHA-256 over ordered record frames. Each text frame contains the marker byte `01`, an eight-byte unsigned big-endian byte length, and the UTF-8 encoded record. The local file reader consumes the BOM and line delimiters before framing, so the digest covers the resulting records rather than the raw file bytes. Direct API input uses surrogate-preserving UTF-8 encoding for text and the marker byte `00` for a non-text value. Matching additionally requires the same assessment, pinned revision, evidence type, and applicable import context, including source, target, and hostname cap. The fingerprint identifies retries. It cannot establish the source's identity or the content's truth, and it does not act as a checksum for individual stored observations.

| Import input | History and evidence behavior |
| --- | --- |
| Exact retry under the same active approval and options | Roll back the retry transaction and return the original batch summary. |
| Partially overlapping or changed input | Create a distinct batch and apply the existing per-evidence duplicate rules. Distinct HTTP batches can retain multiple reports of the same observation. |
| Empty input | Record a successful empty batch. An identical retry returns its existing summary. |
| Malformed individual record | Count it under a sanitized rejection reason and commit surviving valid evidence with its batch and audit entries. |
| Failed read, interrupted transaction, or failed write | Roll back evidence, batch history, and transaction audit writes together. |
| Same input in a separate assessment | Check that assessment's pinned scope and keep its history isolated. |

## Retention and explicit cleanup

Keep the existing 90-day audit retention as the default threshold. Preview lists eligible cleanup without modifying the SQLite file. The operator must explicitly request execution and confirm it.

```powershell
autorecon db cleanup --scope-db .\assessment.sqlite3 --operator-id $operatorId --assessment-id $assessmentId --authorized --dry-run
autorecon db cleanup --scope-db .\assessment.sqlite3 --operator-id $operatorId --assessment-id $assessmentId --authorized --execute --confirm
```

Phase 9 cleanup targets eligible old transient audit events for a closed assessment. Active assessments, evidence rows, import history, authorization records, lifecycle records, and provenance-linked audit entries are protected. The deletion and cleanup audit decision share one transaction. Archived records and backup files remain under the operator's local retention policy.

## Performance and remaining work

Assessment and import history uses limited pages. Scope and assessment keys and history indexes support isolation and ordered queries. Evidence writes remain single-transaction and retain Phase 8's bounded processing. Verification and snapshots can take longer as databases grow. The dashboard retains its existing localhost-only inspection surface. No automatic recovery, file retention, evidence purge, or changes to live capability are part of Phase 9.

See the [test plan](TESTING.md), [security model](SECURITY.md), and [database design](DATABASE.md).

## Verification

The final Windows run passed 322 Python tests, including the localhost dashboard integration, plus 59 dashboard unit tests and three Edge Playwright checks. The first dashboard unit run had four timeouts. The isolated two-worker rerun passed all 59 tests. Ruff lint and formatting, `pip check`, CLI help and version, TypeScript, the production build, and Git diff checks passed. Pytest emitted one Starlette test-client deprecation warning. Node reported that `FORCE_COLOR` overrides `NO_COLOR` during Playwright.
