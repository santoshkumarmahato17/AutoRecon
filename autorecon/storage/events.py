"""Opt-in, append-only journal for local CLI operations and lifecycle decisions."""

import os
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from stat import S_ISREG
from typing import Literal
from uuid import UUID

from autorecon.core.exceptions import AuthorizationError, ConfigurationError, StorageError
from autorecon.utils.file_manager import resolve_local_path

APP_ID = 0x41524345
VERSION = 1
LIMIT = 500
OPERATIONS = {
    "backup": ("database", "Database backup"),
    "restore": ("database", "Database restore"),
    "migrate": ("database", "Database migration"),
    "verify_database": ("database", "Database verification"),
    "import_hostname": ("evidence", "Hostname evidence import"),
    "import_http": ("evidence", "HTTP evidence import"),
    "import_port": ("evidence", "Port evidence import"),
    "import_directory": ("evidence", "Directory evidence import"),
    "generate_report": ("reporting", "Report generation"),
    "verify_report": ("reporting", "Report verification"),
    "startup": ("system", "Application startup"),
    "configuration": ("system", "Configuration validation"),
    "dependency": ("system", "Local tool compatibility check"),
    "normalize_tool_evidence": ("evidence", "Tool evidence normalization"),
}
SUMMARIES = {
    "configuration": "Local settings or inputs failed validation.",
    "authorization": "The operation did not pass authorization or scope validation.",
    "storage": "The local read, write, or verification operation failed.",
    "unexpected": "The operation did not finish. Review the local CLI output.",
    "compatibility": "One or more optional tools were missing or could not be verified.",
}
Outcome = Literal["started", "succeeded", "failed", "rolled_back", "replayed", "warning"]
_SCHEMA = (
    """CREATE TABLE operational_events(
        event_id TEXT PRIMARY KEY, attempt_id TEXT NOT NULL, scope_key TEXT,
        assessment_id TEXT, related_id TEXT, operation TEXT NOT NULL,
        outcome TEXT NOT NULL
            CHECK(outcome IN ('started','succeeded','failed','rolled_back','replayed','warning')),
        recorded_at TEXT NOT NULL, reason TEXT, UNIQUE(attempt_id, outcome))""",
    """CREATE INDEX operational_events_scope_time
        ON operational_events(scope_key, recorded_at DESC, event_id DESC)""",
    """CREATE TABLE notification_audit(
        sequence INTEGER PRIMARY KEY, scope_key TEXT NOT NULL, notification_id TEXT NOT NULL,
        assessment_id TEXT, operator_id TEXT, recorded_at TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('reviewed','resolved')),
        UNIQUE(scope_key, notification_id, status))""",
    """CREATE INDEX notification_audit_lookup
        ON notification_audit(scope_key, notification_id, sequence DESC)""",
)


def event_path() -> Path | None:
    configured = os.environ.get("AUTORECON_EVENT_DB")
    return Path(configured) if configured else None


def scope_key(path: Path | None) -> str | None:
    if path is None:
        return None
    normalized = os.path.normcase(str(resolve_local_path(path)))
    return sha256(normalized.encode("utf-8")).hexdigest()


def timestamp() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


class EventJournal:
    def __init__(self, path: Path, evidence: Path | None = None) -> None:
        if not str(path).strip() or path == Path("."):
            raise StorageError("Choose a local event journal file.")
        self.path = resolve_local_path(path)
        if evidence is not None:
            source = resolve_local_path(evidence)
            if self.path == source or (
                self.path.exists() and source.exists() and self.path.samefile(source)
            ):
                raise StorageError("Choose an event journal separate from the assessment database.")

    @contextmanager
    def connect(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        mode = "rwc" if write else "ro"
        try:
            if self.path.exists() and not S_ISREG(self.path.stat().st_mode):
                raise StorageError("The event journal must be a local regular file.")
            if self.path.exists():
                with self.path.open("rb") as source:
                    header = source.read(20)
                if header and (
                    not header.startswith(b"SQLite format 3\x00") or header[18:20] != b"\x01\x01"
                ):
                    raise StorageError("The event journal must use rollback-journal SQLite.")
            with closing(
                sqlite3.connect(f"{self.path.as_uri()}?mode={mode}", uri=True, timeout=1)
            ) as conn:
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA trusted_schema=OFF")
                if not write:
                    conn.execute("PRAGMA query_only=ON")
                conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                with conn:
                    identity = conn.execute("PRAGMA application_id").fetchone()[0]
                    version = conn.execute("PRAGMA user_version").fetchone()[0]
                    if (
                        write
                        and identity == version == 0
                        and not conn.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone()
                    ):
                        for statement in _SCHEMA:
                            conn.execute(statement)
                        conn.execute(f"PRAGMA application_id={APP_ID}")
                        conn.execute(f"PRAGMA user_version={VERSION}")
                    elif (identity, version) != (APP_ID, VERSION):
                        raise StorageError(
                            "The configured event journal has an unsupported format."
                        )
                    yield conn
        except (OSError, sqlite3.Error) as exc:
            raise StorageError("The local event journal is unavailable.") from exc

    def record(
        self,
        attempt: UUID,
        operation: str,
        outcome: Outcome,
        *,
        binding: str | None,
        assessment: UUID | None = None,
        related: UUID | None = None,
        reason: str | None = None,
    ) -> None:
        if operation not in OPERATIONS or (reason is not None and reason not in SUMMARIES):
            raise ValueError("Unknown event code.")
        # A retained batch replay can use a new invocation ID without creating another success row.
        identity = (
            sha256(f"{binding}:{operation}:{related}".encode()).hexdigest()
            if outcome == "succeeded" and related and operation.startswith("import_")
            else sha256(f"{attempt}:{outcome}".encode()).hexdigest()
        )
        with self.connect(write=True) as conn:
            conn.execute(
                """INSERT INTO operational_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT DO NOTHING""",
                (
                    identity,
                    str(attempt),
                    binding,
                    str(assessment) if assessment else None,
                    str(related) if related else None,
                    operation,
                    outcome,
                    timestamp(),
                    reason,
                ),
            )

    @staticmethod
    def rows(
        conn: sqlite3.Connection,
        binding: str | None,
        assessment: UUID | None,
        start: str | None,
        end: str | None,
    ) -> list[sqlite3.Row]:
        predicates = ["(scope_key = ? OR scope_key IS NULL)"]
        args: list = [binding]
        if assessment is not None:
            predicates.append("assessment_id = ?")
            args.append(str(assessment))
        if start is not None:
            predicates.append("recorded_at >= ?")
            args.append(start)
        if end is not None:
            predicates.append("recorded_at < ?")
            args.append(end)
        return conn.execute(
            "SELECT * FROM operational_events WHERE "
            + " AND ".join(predicates)
            + " ORDER BY recorded_at DESC, event_id DESC LIMIT ?",
            [*args, LIMIT + 1],
        ).fetchall()

    @staticmethod
    def states(conn: sqlite3.Connection, binding: str, ids: list[str]) -> dict[str, str]:
        if not ids:
            return {}
        # Each ID has at most two transitions. The query stays below SQLite's parameter limits.
        states = {}
        for offset in range(0, len(ids), 250):
            part = ids[offset : offset + 250]
            marks = ", ".join("?" for _ in part)
            for row in conn.execute(
                f"""SELECT notification_id, status FROM notification_audit
                    WHERE scope_key=? AND notification_id IN ({marks}) ORDER BY sequence""",
                [binding, *part],
            ):
                states[row[0]] = row[1]
        return states

    def transition(
        self,
        binding: str,
        notification: str,
        assessment: UUID | None,
        operator: UUID | None,
        base: str,
        target: Literal["reviewed", "resolved"],
    ) -> None:
        if base == "expired":
            raise ConfigurationError("An expired notification cannot be changed.")
        if assessment is not None and operator is None:
            raise AuthorizationError("A recorded assessment operator is required.")
        with self.connect(write=True) as conn:
            current = self.states(conn, binding, [notification]).get(notification, base)
            if (current, target) not in {("new", "reviewed"), ("reviewed", "resolved")}:
                raise ConfigurationError("That notification status transition is unavailable.")
            conn.execute(
                """INSERT INTO notification_audit
                   (scope_key, notification_id, assessment_id, operator_id, recorded_at, status)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    binding,
                    notification,
                    str(assessment) if assessment else None,
                    str(operator) if operator else None,
                    timestamp(),
                    target,
                ),
            )

    @staticmethod
    def audit_rows(
        conn: sqlite3.Connection,
        binding: str,
        assessment: UUID | None,
        start: str | None,
        end: str | None,
    ) -> list[sqlite3.Row]:
        predicates = ["scope_key=?"]
        args: list = [binding]
        if assessment is not None:
            predicates.append("assessment_id=?")
            args.append(str(assessment))
        if start is not None:
            predicates.append("recorded_at>=?")
            args.append(start)
        if end is not None:
            predicates.append("recorded_at<?")
            args.append(end)
        return conn.execute(
            "SELECT sequence, assessment_id, recorded_at, status FROM notification_audit WHERE "
            + " AND ".join(predicates)
            + " ORDER BY recorded_at DESC, sequence DESC LIMIT ?",
            [*args, LIMIT + 1],
        ).fetchall()
