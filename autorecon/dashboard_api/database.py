"""Open verified local SQLite files using a select-only connection."""

import ctypes
import os
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from stat import S_ISREG

from autorecon.core.exceptions import StorageError
from autorecon.dashboard_api.errors import DatabaseStatus, DatabaseUnavailable
from autorecon.storage.database import read_schema_version
from autorecon.utils.file_manager import resolve_local_path

_KEYS = {
    "scope_revisions": ("scope_id", "revision"),
    "scope_assessments": ("assessment_id",),
    "hostname_findings": ("assessment_id", "hostname"),
    "hostname_observations": ("assessment_id", "hostname", "source", "original_hostname"),
    "http_observations": ("observation_id",),
    "audit_events": ("event_id",),
}
_REQUIRED = {
    "scope_revisions": {
        "scope_id",
        "revision",
        "previous_revision",
        "approved_at",
        "expires_at",
        "acknowledged",
        "reason",
        "rules",
    },
    "scope_assessments": {"assessment_id", "scope_id", "revision"},
    "hostname_findings": {"assessment_id", "hostname", "first_seen_at"},
    "hostname_observations": {
        "assessment_id",
        "hostname",
        "source",
        "original_hostname",
        "observed_at",
    },
    "http_observations": {
        "observation_id",
        "assessment_id",
        "hostname",
        "scheme",
        "port",
        "outcome",
        "http_status",
        "error_category",
        "final_origin",
        "observed_at",
        "imported_at",
        "source",
        "metadata",
    },
    "audit_events": {
        "event_id",
        "assessment_id",
        "scope_id",
        "revision",
        "occurred_at",
        "kind",
        "allowed",
        "reason",
    },
}
_FUNCTIONS = {
    "coalesce",
    "count",
    "instr",
    "json_type",
    "json_valid",
    "length",
    "lower",
    "max",
    "min",
    "row_number",
    "substr",
    "sum",
}


def _windows_remote_drive(path: Path) -> bool:
    if str(path).startswith(("\\\\", "//")):
        return True
    if os.name != "nt":
        return False
    return ctypes.windll.kernel32.GetDriveTypeW(path.absolute().anchor) == 4


def _authorize(
    code: int,
    detail: str | None,
    field: str | None,
    database: str | None,
    _: str | None,
) -> int:
    if code == sqlite3.SQLITE_SELECT:
        return sqlite3.SQLITE_OK
    if code == sqlite3.SQLITE_READ and detail in _REQUIRED:
        # A table-only read such as count(*) has no database or column name.
        if (field == "" and database in {None, "main"}) or (
            database == "main" and field in _REQUIRED[detail]
        ):
            return sqlite3.SQLITE_OK
    if code == sqlite3.SQLITE_FUNCTION and field in _FUNCTIONS:
        return sqlite3.SQLITE_OK
    if code == sqlite3.SQLITE_TRANSACTION and detail in {"BEGIN", "ROLLBACK"}:
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


class ReadOnlyDatabase:
    """Pin the operator-selected path and open a fresh snapshot for every operation."""

    def __init__(self, path: Path | None) -> None:
        self._path: Path | None = None
        self._configured = path is not None
        if path is None:
            return
        try:
            if _windows_remote_drive(path.expanduser()):
                return
            resolved = resolve_local_path(path)
            if not _windows_remote_drive(resolved):
                self._path = resolved
        except (StorageError, OSError, RuntimeError, ValueError):
            return

    def status(self) -> DatabaseStatus:
        try:
            with self.connect():
                return "ready"
        except DatabaseUnavailable as exc:
            return exc.state

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """Yield a transaction on a verified read-only connection."""
        path = self._path
        if path is None:
            raise DatabaseUnavailable("unavailable" if self._configured else "not_configured")
        self._check_header(path)
        try:
            with closing(
                sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1.0)
            ) as conn:
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA query_only=ON")
                conn.execute("PRAGMA trusted_schema=OFF")
                if (
                    conn.execute("PRAGMA query_only").fetchone()[0] != 1
                    or conn.execute("PRAGMA trusted_schema").fetchone()[0] != 0
                    or conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
                ):
                    raise DatabaseUnavailable("incompatible")
                conn.execute("BEGIN")
                try:
                    read_schema_version(conn)
                except StorageError:
                    raise DatabaseUnavailable("incompatible") from None
                self._verify_schema(conn)
                conn.set_authorizer(_authorize)
                yield conn
        except sqlite3.Error as exc:
            code = getattr(exc, "sqlite_errorcode", 0) & 0xFF
            state = (
                "incompatible"
                if code in {sqlite3.SQLITE_NOTADB, sqlite3.SQLITE_CORRUPT}
                else "unavailable"
            )
            raise DatabaseUnavailable(state) from None

    @staticmethod
    def _check_header(path: Path) -> None:
        try:
            if not S_ISREG(path.stat().st_mode):
                raise DatabaseUnavailable("unavailable")
            with path.open("rb") as stream:
                header = stream.read(100)
        except OSError:
            raise DatabaseUnavailable("unavailable") from None
        if not header.startswith(b"SQLite format 3\x00") or header[18:20] != b"\x01\x01":
            raise DatabaseUnavailable("incompatible")

    @staticmethod
    def _verify_schema(conn: sqlite3.Connection) -> None:
        tables = {
            row["name"]
            for row in conn.execute("PRAGMA table_list")
            if row["schema"] == "main" and row["type"] == "table"
        }
        for table, required in _REQUIRED.items():
            if table not in tables:
                raise DatabaseUnavailable("incompatible")
            columns = conn.execute("SELECT name, pk FROM pragma_table_info(?)", (table,)).fetchall()
            keyed = sorted((row["pk"], row["name"]) for row in columns if row["pk"])
            if (
                not required.issubset(row["name"] for row in columns)
                or tuple(column for _, column in keyed) != _KEYS[table]
            ):
                raise DatabaseUnavailable("incompatible")
