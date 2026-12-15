"""Inspect assessment history and administer its local lifecycle and audit retention."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, TypeGuard
from uuid import UUID

from autorecon.core.exceptions import AuthorizationError, ConfigurationError
from autorecon.models.hostnames import validate_source_label
from autorecon.models.supplied_evidence import MAX_SQLITE_INTEGER

if TYPE_CHECKING:
    from autorecon.storage.scope_review import ScopeRevision

DEFAULT_HISTORY_LIMIT = 50
MAX_HISTORY_LIMIT = 100
_EVIDENCE_TABLES = (
    "hostname_observations",
    "http_observations",
    "port_observations",
    "directory_observations",
)
_EVIDENCE_KINDS = ("hostname", "http", "port", "directory")
_EXPIRED_AUDIT_EVENTS = """
    WHERE assessment_id = ? AND occurred_at < ?
    AND import_batch_id IS NULL AND kind IN ('target', 'dns', 'peer', 'redirect')
"""


class AssessmentState(StrEnum):
    ACTIVE = "active"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    ARCHIVED = "archived"


_TRANSITIONS = {
    AssessmentState.ACTIVE: {AssessmentState.COMPLETED, AssessmentState.CANCELLED},
    AssessmentState.COMPLETED: {AssessmentState.ARCHIVED},
    AssessmentState.CANCELLED: {AssessmentState.ARCHIVED},
    AssessmentState.ARCHIVED: set(),
}


@dataclass(frozen=True)
class AssessmentHistoryRow:
    assessment_id: UUID
    scope_id: UUID
    scope_revision: int
    operator_id: UUID
    state: AssessmentState
    created_at: datetime | None
    changed_at: datetime | None
    approved_at: datetime
    expires_at: datetime
    counts: tuple[int, ...]


@dataclass(frozen=True)
class ImportHistoryRow:
    batch_id: UUID
    assessment_id: UUID
    scope_revision: int
    evidence_kind: str
    imported_at: datetime
    sources: tuple[str, ...]
    accepted: int
    rejected: int
    duplicates: int
    rejection_reasons: dict[str, int]


def create_history_schema(connection: sqlite3.Connection) -> None:
    """Add lifecycle storage and history indexes inside the caller's migration."""
    connection.execute("""
        CREATE TABLE assessment_lifecycle (
            assessment_id TEXT PRIMARY KEY NOT NULL REFERENCES scope_assessments (assessment_id),
            state TEXT NOT NULL CHECK (state IN ('completed', 'cancelled', 'archived')),
            changed_at TEXT NOT NULL
        )
    """)
    connection.execute("""
        CREATE INDEX scope_revisions_history_owner
        ON scope_revisions (operator_id, scope_id, revision)
    """)
    connection.execute("""
        CREATE INDEX scope_assessments_history_revision
        ON scope_assessments (scope_id, revision, assessment_id)
    """)
    connection.execute("""
        CREATE INDEX audit_events_history_assessment
        ON audit_events (assessment_id, kind, reason, occurred_at)
    """)


def _version(connection: sqlite3.Connection) -> int:
    from autorecon.storage.database import read_schema_version

    return read_schema_version(connection)


def _require_migrated(connection: sqlite3.Connection) -> None:
    if _version(connection) == 0:
        raise ConfigurationError(
            "Run db migrate before using assessment lifecycle or import history."
        )


def _state(connection: sqlite3.Connection, assessment_id: UUID) -> AssessmentState:
    row = connection.execute(
        """SELECT COALESCE(l.state, 'active') FROM scope_assessments a
        LEFT JOIN assessment_lifecycle l USING (assessment_id)
        WHERE a.assessment_id = ?""",
        (str(assessment_id),),
    ).fetchone()
    if row is None:
        raise AuthorizationError("Unknown scope assessment.")
    return AssessmentState(row[0])


def require_active_assessment(connection: sqlite3.Connection, assessment_id: UUID) -> None:
    """Apply lifecycle protection inside the same transaction as evidence writes."""
    if _version(connection) and _state(connection, assessment_id) != AssessmentState.ACTIVE:
        raise AuthorizationError("The assessment lifecycle no longer accepts evidence.")


def _validate_operator(operator_id: UUID, acknowledged: bool) -> None:
    if not isinstance(operator_id, UUID) or acknowledged is not True:
        raise AuthorizationError("Explicit operator acknowledgement is required.")


def _validate_page(limit: int, offset: int) -> None:
    if type(limit) is not int or not 1 <= limit <= MAX_HISTORY_LIMIT:
        raise ConfigurationError(f"Choose a history page size between 1 and {MAX_HISTORY_LIMIT}.")
    if type(offset) is not int or not 0 <= offset <= MAX_SQLITE_INTEGER:
        raise ConfigurationError("Choose a valid nonnegative history offset.")


def _label(value: object) -> TypeGuard[str]:
    if not isinstance(value, str):
        return False
    try:
        validate_source_label(value)
    except ConfigurationError:
        return False
    return True


def _count(value: object) -> int:
    if type(value) is not int or not 0 <= value <= MAX_SQLITE_INTEGER:
        raise ValueError("Invalid count.")
    return value


class AssessmentHistory:
    """Read and administer local metadata for an explicitly acknowledged operator."""

    def __init__(
        self, path: Path, *, clock: Callable[[], datetime] = lambda: datetime.now(UTC)
    ) -> None:
        from autorecon.storage.database import _local_path
        from autorecon.storage.scope_review import ScopeReview

        self._path = _local_path(path)
        self._store = ScopeReview(self._path, initialize=False, clock=clock)
        self._clock = clock

    @contextmanager
    def _read_history(self) -> Iterator[sqlite3.Connection]:
        from autorecon.storage.database import _open_database

        with _open_database(self._path) as connection:
            connection.row_factory = sqlite3.Row
            connection.execute("BEGIN")
            yield connection

    def _owned_revision(
        self, connection: sqlite3.Connection, assessment_id: UUID, operator_id: UUID
    ) -> ScopeRevision:
        revision = self._store._assessment_revision(connection, assessment_id)
        if revision.operator_id != operator_id:
            raise AuthorizationError("The assessment is unavailable to the recorded operator.")
        return revision

    def require_owner(self, assessment_id: UUID, operator_id: UUID, *, acknowledged: bool) -> None:
        """Check the recorded owner of a pinned assessment without changing any state."""
        _validate_operator(operator_id, acknowledged)
        with self._read_history() as connection:
            self._owned_revision(connection, assessment_id, operator_id)

    def list_assessments(
        self,
        operator_id: UUID,
        *,
        acknowledged: bool,
        assessment_id: UUID | None = None,
        limit: int = DEFAULT_HISTORY_LIMIT,
        offset: int = 0,
    ) -> tuple[AssessmentHistoryRow, ...]:
        """Read an ordered page of owned assessment summaries, including archived work."""
        _validate_operator(operator_id, acknowledged)
        _validate_page(limit, offset)
        with self._read_history() as connection:
            migrated = _version(connection) != 0
            if assessment_id is not None:
                self._owned_revision(connection, assessment_id, operator_id)
            counts = ", ".join(
                f"(SELECT COUNT(*) FROM {table} e WHERE e.assessment_id = a.assessment_id) "
                f"AS {kind}_count"
                if self._store._has_table(connection, table)
                else f"0 AS {kind}_count"
                for kind, table in zip(_EVIDENCE_KINDS, _EVIDENCE_TABLES, strict=True)
            )
            lifecycle = (
                "COALESCE(l.state, 'active') AS state, l.changed_at"
                if migrated
                else ("'active' AS state, NULL AS changed_at")
            )
            join = "LEFT JOIN assessment_lifecycle l USING (assessment_id)" if migrated else ""
            rows = connection.execute(
                f"""SELECT a.assessment_id, a.scope_id, a.revision, r.operator_id,
                    r.approved_at, r.expires_at, {lifecycle}, {counts},
                    (SELECT MIN(e.occurred_at) FROM audit_events e
                        WHERE e.assessment_id = a.assessment_id AND e.kind = 'authorization'
                        AND e.reason = 'assessment_acknowledged') AS created_at
                    FROM scope_assessments a JOIN scope_revisions r
                        ON a.scope_id = r.scope_id AND a.revision = r.revision
                    {join}
                    WHERE r.operator_id = ? AND (? IS NULL OR a.assessment_id = ?)
                    ORDER BY a.assessment_id LIMIT ? OFFSET ?""",
                (
                    str(operator_id),
                    str(assessment_id) if assessment_id is not None else None,
                    str(assessment_id) if assessment_id is not None else None,
                    limit,
                    offset,
                ),
            )
            return tuple(
                AssessmentHistoryRow(
                    UUID(row["assessment_id"]),
                    UUID(row["scope_id"]),
                    row["revision"],
                    UUID(row["operator_id"]),
                    AssessmentState(row["state"]),
                    datetime.fromisoformat(row["created_at"]) if row["created_at"] else None,
                    datetime.fromisoformat(row["changed_at"]) if row["changed_at"] else None,
                    datetime.fromisoformat(row["approved_at"]),
                    datetime.fromisoformat(row["expires_at"]),
                    tuple(row[f"{kind}_count"] for kind in _EVIDENCE_KINDS),
                )
                for row in rows
            )

    def transition(
        self,
        assessment_id: UUID,
        operator_id: UUID,
        state: AssessmentState,
        *,
        acknowledged: bool,
    ) -> AssessmentState:
        """Change the state of an owned assessment and retain its audit atomically."""
        from autorecon.storage.scope_review import _timestamp, _utc

        _validate_operator(operator_id, acknowledged)
        if not isinstance(state, AssessmentState):
            raise ConfigurationError("Choose a recognized assessment state.")
        with self._store._connection(write=True) as connection:
            _require_migrated(connection)
            revision = self._owned_revision(connection, assessment_id, operator_id)
            current = _state(connection, assessment_id)
            if state not in _TRANSITIONS[current]:
                raise ConfigurationError("The requested assessment transition is not allowed.")
            now = _utc(self._clock())
            prior = connection.execute(
                "SELECT changed_at FROM assessment_lifecycle WHERE assessment_id = ?",
                (str(assessment_id),),
            ).fetchone()
            if now < revision.approved_at or (prior and _timestamp(now) < prior[0]):
                raise ConfigurationError("The assessment transition timestamp is invalid.")
            connection.execute(
                """INSERT INTO assessment_lifecycle (assessment_id, state, changed_at)
                VALUES (?, ?, ?) ON CONFLICT (assessment_id) DO UPDATE
                SET state = excluded.state, changed_at = excluded.changed_at""",
                (str(assessment_id), state.value, _timestamp(now)),
            )
            self._store._event(
                connection,
                now,
                "assessment_lifecycle",
                f"assessment_{state.value}",
                revision,
                assessment_id=assessment_id,
                allowed=True,
            )
        return state

    def list_imports(
        self,
        assessment_id: UUID,
        operator_id: UUID,
        *,
        acknowledged: bool,
        limit: int = DEFAULT_HISTORY_LIMIT,
        offset: int = 0,
    ) -> tuple[ImportHistoryRow, ...]:
        """Read a newest-first page of batch metadata and redacted decisions."""
        _validate_operator(operator_id, acknowledged)
        _validate_page(limit, offset)
        with self._read_history() as connection:
            _require_migrated(connection)
            revision = self._owned_revision(connection, assessment_id, operator_id)
            rows = connection.execute(
                """SELECT batch_id, evidence_kind, imported_at, context, summary, rejection_reasons
                FROM import_batches WHERE assessment_id = ? AND scope_revision = ?
                AND fingerprint IS NOT NULL
                ORDER BY imported_at DESC, batch_id DESC LIMIT ? OFFSET ?""",
                (str(assessment_id), revision.revision, limit, offset),
            )
            return tuple(
                self._import_summary(row, assessment_id, revision.revision) for row in rows
            )

    @staticmethod
    def _import_summary(row: sqlite3.Row, assessment_id: UUID, revision: int) -> ImportHistoryRow:
        try:
            context = json.loads(row["context"])
            summary = json.loads(row["summary"])
            reasons = json.loads(row["rejection_reasons"])
            kind = row["evidence_kind"]
            if kind not in _EVIDENCE_KINDS:
                raise ValueError("Invalid evidence kind.")
            sources = (context.get("source"), *summary.get("sources", ()))
            accepted = (
                sum(_count(summary[key]) for key in ("reachable", "unreachable", "failed"))
                if kind == "http"
                else _count(summary["accepted"])
            )
            return ImportHistoryRow(
                UUID(row["batch_id"]),
                assessment_id,
                revision,
                kind,
                datetime.fromisoformat(row["imported_at"]),
                tuple(sorted({source for source in sources if _label(source)})),
                accepted,
                _count(summary["rejected"]),
                _count(summary.get("duplicates", 0)),
                {key: _count(count) for key, count in reasons.items() if _label(key)},
            )
        except (AttributeError, KeyError, TypeError, ValueError):
            raise ConfigurationError("Import history contains invalid metadata.") from None

    def cleanup_audit(
        self,
        assessment_id: UUID,
        operator_id: UUID,
        *,
        acknowledged: bool,
        execute: bool = False,
        confirm: bool = False,
    ) -> int:
        """Preview or purge expired transient audit events for an owned closed assessment."""
        from autorecon.storage.scope_review import DEFAULT_RETENTION_DAYS, _timestamp, _utc

        _validate_operator(operator_id, acknowledged)
        if execute and confirm is not True:
            raise ConfigurationError("Audit cleanup requires explicit confirmation.")
        if not execute:
            self._store._require_rollback_journal()
        with self._store._connection(write=execute, read_only=not execute) as connection:
            if not execute:
                connection.execute("BEGIN")
            _require_migrated(connection)
            revision = self._owned_revision(connection, assessment_id, operator_id)
            if _state(connection, assessment_id) == AssessmentState.ACTIVE:
                if execute:
                    raise AuthorizationError("Active assessments are protected from audit cleanup.")
                return 0
            now = _utc(self._clock())
            args = (str(assessment_id), _timestamp(now - timedelta(days=DEFAULT_RETENTION_DAYS)))
            if not execute:
                return connection.execute(
                    "SELECT COUNT(*) FROM audit_events" + _EXPIRED_AUDIT_EVENTS, args
                ).fetchone()[0]
            removed = connection.execute("DELETE FROM audit_events" + _EXPIRED_AUDIT_EVENTS, args)
            self._store._event(
                connection,
                now,
                "cleanup",
                "assessment_audit_cleanup",
                revision,
                assessment_id=assessment_id,
                allowed=True,
                removed_count=removed.rowcount,
            )
            return removed.rowcount
