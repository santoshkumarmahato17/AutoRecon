"""Open verified local SQLite files using a select-only connection."""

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
    "assessment_lifecycle": ("assessment_id",),
    "directory_observations": ("observation_id",),
    "port_observations": ("observation_id",),
    "import_batches": ("batch_id",),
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
_INTELLIGENCE_COLUMNS = {
    "assessment_lifecycle": {"assessment_id", "state"},
    "directory_observations": {
        "observation_id",
        "assessment_id",
        "scope_revision",
        "hostname",
        "original_path",
        "normalized_path",
        "normalized_url",
        "reported_status_code",
        "observed_at",
        "source",
    },
    "port_observations": {
        "observation_id",
        "assessment_id",
        "scope_revision",
        "target",
        "port",
        "state",
        "observed_at",
        "source",
    },
    "import_batches": {
        "assessment_id",
        "scope_revision",
        "batch_id",
        "imported_at",
        "evidence_kind",
        "summary",
        "rejection_reasons",
    },
}
_PROVENANCE_TABLES = {
    "audit_events",
    "hostname_observations",
    "http_observations",
    "directory_observations",
    "port_observations",
}


class DashboardConnection(sqlite3.Connection):
    """Read-only snapshot plus verified optional columns for intelligence views."""

    schema_version: int
    file_size: int
    optional_tables: frozenset[str]
    linked_tables: frozenset[str]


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


def _authorize_intelligence(
    code: int,
    detail: str | None,
    field: str | None,
    database: str | None,
    source: str | None,
) -> int:
    if code == sqlite3.SQLITE_FUNCTION and field in {"date", "strftime"}:
        return sqlite3.SQLITE_OK
    if code == sqlite3.SQLITE_READ and database in {None, "main"}:
        if field == "" and detail in _INTELLIGENCE_COLUMNS:
            return sqlite3.SQLITE_OK
        if database == "main" and (
            field in _INTELLIGENCE_COLUMNS.get(detail or "", set())
            or (field == "import_batch_id" and detail in _PROVENANCE_TABLES)
        ):
            return sqlite3.SQLITE_OK
    return _authorize(code, detail, field, database, source)


class ReadOnlyDatabase:
    """Pin the operator-selected path and open a fresh snapshot for every operation."""

    def __init__(self, path: Path | None) -> None:
        self._path: Path | None = None
        self._configured = path is not None
        if path is None:
            return
        try:
            self._path = resolve_local_path(path)
        except (StorageError, OSError, RuntimeError, ValueError):
            return

    def status(self) -> DatabaseStatus:
        try:
            with self.connect():
                return "ready"
        except DatabaseUnavailable as exc:
            return exc.state

    @contextmanager
    def connect(self, *, intelligence: bool = False) -> Iterator[DashboardConnection]:
        """Yield a transaction on a verified read-only connection."""
        path = self._path
        if path is None:
            raise DatabaseUnavailable("unavailable" if self._configured else "not_configured")
        self._check_header(path)
        try:
            with closing(
                sqlite3.connect(
                    path.as_uri() + "?mode=ro",
                    uri=True,
                    timeout=1.0,
                    factory=DashboardConnection,
                )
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
                    conn.schema_version = read_schema_version(conn)
                except StorageError:
                    raise DatabaseUnavailable("incompatible") from None
                tables = self._verify_schema(conn)
                if intelligence:
                    self._verify_intelligence_schema(conn, tables)
                    conn.file_size = path.stat().st_size
                conn.set_authorizer(_authorize_intelligence if intelligence else _authorize)
                yield conn
        except OSError:
            raise DatabaseUnavailable("unavailable") from None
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
    def _verify_schema(conn: sqlite3.Connection) -> set[str]:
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
        return tables

    @staticmethod
    def _verify_intelligence_schema(conn: DashboardConnection, tables: set[str]) -> None:
        optional = tables & _INTELLIGENCE_COLUMNS.keys()
        linked = set()
        for table in optional | (tables & _PROVENANCE_TABLES):
            info = conn.execute("SELECT name, pk FROM pragma_table_info(?)", (table,)).fetchall()
            columns = {row["name"] for row in info}
            if table in optional:
                keyed = sorted((row["pk"], row["name"]) for row in info if row["pk"])
                if (
                    not _INTELLIGENCE_COLUMNS[table] <= columns
                    or tuple(column for _, column in keyed) != _KEYS[table]
                ):
                    raise DatabaseUnavailable("incompatible")
            if table in _PROVENANCE_TABLES and "import_batch_id" in columns:
                linked.add(table)
        conn.optional_tables = frozenset(optional)
        conn.linked_tables = frozenset(linked)
