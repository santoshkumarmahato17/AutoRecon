"""Track provenance and idempotent retries inside the existing import transaction."""

import json
import sqlite3
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass
from hashlib import sha256
from uuid import UUID, uuid4

from autorecon.core.exceptions import StorageError
from autorecon.models.directory_observations import DirectoryImportSummary
from autorecon.models.hostnames import HostnameImportSummary
from autorecon.models.http_observations import HTTPImportSummary
from autorecon.models.port_observations import PortImportSummary

type ImportSummary = (
    HostnameImportSummary | HTTPImportSummary | PortImportSummary | DirectoryImportSummary
)


@dataclass
class ImportTrace:
    """Transaction evidence consumed after the import call returns."""

    batch_id: UUID | None = None
    rolled_back: bool = False
    replayed: bool = False


_LINKED_TABLES = frozenset(
    {
        "hostname_observations",
        "http_observations",
        "port_observations",
        "directory_observations",
        "audit_events",
    }
)


def create_import_history_schema(connection: sqlite3.Connection) -> None:
    connection.execute(
        """CREATE TABLE import_batches (
            batch_id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL,
            scope_revision INTEGER NOT NULL,
            evidence_kind TEXT NOT NULL CHECK (
                evidence_kind IN ('hostname', 'http', 'port', 'directory')
            ),
            imported_at TEXT NOT NULL,
            context TEXT NOT NULL,
            fingerprint TEXT,
            summary TEXT NOT NULL DEFAULT '{}',
            rejection_reasons TEXT NOT NULL DEFAULT '{}',
            FOREIGN KEY (assessment_id, scope_revision)
                REFERENCES scope_assessments(assessment_id, revision),
            UNIQUE (assessment_id, scope_revision, evidence_kind, context, fingerprint)
        )"""
    )
    connection.execute(
        "CREATE INDEX import_batches_assessment_time "
        "ON import_batches(assessment_id, imported_at DESC, batch_id DESC)"
    )
    connection.execute(
        """CREATE TRIGGER scope_assessments_immutable_binding
        BEFORE UPDATE OF scope_id, revision ON scope_assessments
        WHEN NEW.scope_id != OLD.scope_id OR NEW.revision != OLD.revision
        BEGIN SELECT RAISE(ABORT, 'assessment scope binding is immutable'); END"""
    )
    for table in sorted(_LINKED_TABLES):
        connection.execute(
            f"ALTER TABLE {table} ADD COLUMN import_batch_id TEXT "
            "REFERENCES import_batches(batch_id)"
        )
        connection.execute(f"CREATE INDEX {table}_import_batch ON {table}(import_batch_id)")


class ImportBatch:
    """Stage evidence and audit linkage, then replay an identical committed batch if present."""

    def __init__(
        self,
        connection: sqlite3.Connection,
        assessment_id: UUID,
        revision: int,
        kind: str,
        imported_at: str,
        context: dict[str, str | int | None],
    ) -> None:
        if not connection.in_transaction:
            raise StorageError("Import history requires an active import transaction.")
        self._connection = connection
        self._assessment_id = str(assessment_id)
        self._batch_id = str(uuid4())
        self._key = (self._assessment_id, revision, kind, json.dumps(context, sort_keys=True))
        self._digest = sha256()
        self._rejections: Counter[str] = Counter()
        connection.execute(
            """INSERT INTO import_batches
            (assessment_id, scope_revision, evidence_kind, context, batch_id, imported_at)
            VALUES (?, ?, ?, ?, ?, ?)""",
            (*self._key, self._batch_id, imported_at),
        )

    def records(self, records: Iterable[str]) -> Iterator[str]:
        for record in records:
            if isinstance(record, str):
                encoded = record.encode("utf-8", errors="surrogatepass")
                self._digest.update(b"\x01" + len(encoded).to_bytes(8, "big"))
                self._digest.update(encoded)
            else:
                self._digest.update(b"\x00")
            yield record

    def link(self, table: str, rowid: int | None) -> None:
        if table not in _LINKED_TABLES or rowid is None:
            raise StorageError("Could not link imported evidence to its batch.")
        result = self._connection.execute(
            f"""UPDATE {table} SET import_batch_id = ?
            WHERE rowid = ? AND assessment_id = ? AND import_batch_id IS NULL""",
            (self._batch_id, rowid, self._assessment_id),
        )
        if result.rowcount != 1:
            raise StorageError("Could not link imported evidence to its batch.")

    def audit(self, rowid: int | None, reason: str, *, allowed: bool) -> None:
        self.link("audit_events", rowid)
        if not allowed:
            self._rejections[reason] += 1

    def finish[Summary: ImportSummary](
        self, summary: Summary, trace: ImportTrace | None = None
    ) -> Summary:
        fingerprint = self._digest.hexdigest()
        prior = self._connection.execute(
            """SELECT summary, batch_id FROM import_batches
            WHERE assessment_id = ? AND scope_revision = ?
            AND evidence_kind = ? AND context = ? AND fingerprint = ?""",
            (*self._key, fingerprint),
        ).fetchone()
        if prior is not None:
            self._connection.rollback()
            if trace is not None:
                trace.batch_id = UUID(prior[1])
                trace.replayed = True
            values = json.loads(prior[0])
            if "sources" in values:
                values["sources"] = tuple(values["sources"])
            if "assessment_id" in values:
                values["assessment_id"] = UUID(values["assessment_id"])
            summary = type(summary)(**values)
        else:
            if trace is not None:
                trace.batch_id = UUID(self._batch_id)
            values = asdict(summary)
            if "assessment_id" in values:
                values["assessment_id"] = str(values["assessment_id"])
            self._connection.execute(
                """UPDATE import_batches SET fingerprint = ?, summary = ?, rejection_reasons = ?
                WHERE batch_id = ?""",
                (
                    fingerprint,
                    json.dumps(values, sort_keys=True),
                    json.dumps(self._rejections, sort_keys=True),
                    self._batch_id,
                ),
            )
        return summary


def start_import_batch(
    connection: sqlite3.Connection,
    assessment_id: UUID,
    revision: int,
    kind: str,
    imported_at: str,
    context: dict[str, str | int | None],
    *,
    dry_run: bool = False,
) -> ImportBatch | None:
    if dry_run or connection.execute("PRAGMA user_version").fetchone()[0] == 0:
        return None
    return ImportBatch(connection, assessment_id, revision, kind, imported_at, context)
