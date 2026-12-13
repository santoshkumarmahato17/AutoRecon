"""Local AutoRecon database maintenance and recovery."""

import ctypes
import os
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from tempfile import mkstemp
from time import monotonic
from uuid import uuid4

from autorecon.core.exceptions import ConfigurationError, StorageError
from autorecon.utils.evidence_file import require_local_file
from autorecon.utils.file_manager import resolve_local_path

DATABASE_VERSION = 1
_CORE_TABLES = {"scope_revisions", "scope_assessments", "audit_events"}
_EVIDENCE_KINDS = {
    "hostname_observations": "hostname",
    "http_observations": "http",
    "port_observations": "port",
    "directory_observations": "directory",
}


@dataclass(frozen=True)
class DatabaseStatus:
    version: int
    latest_version: int = DATABASE_VERSION


def read_schema_version(connection: sqlite3.Connection) -> int:
    """Return a supported version without making database changes."""
    version = connection.execute("PRAGMA user_version").fetchone()[0]
    if not 0 <= version <= DATABASE_VERSION:
        raise StorageError("Unsupported AutoRecon database schema version.")
    return version


def _check_local_drive(path: Path) -> None:
    if os.name == "nt" and ctypes.windll.kernel32.GetDriveTypeW(path.absolute().anchor) == 4:
        raise ConfigurationError("Database operations require a local drive.")


def _local_path(path: Path, *, destination: bool = False) -> Path:
    path = path.expanduser()
    if str(path).startswith(("\\\\", "//")):
        raise ConfigurationError("Database operations require a local path.")
    _check_local_drive(path)
    if destination and path.is_symlink():
        raise ConfigurationError("Choose a database destination without a symbolic link.")
    resolved = resolve_local_path(path)
    _check_local_drive(resolved)
    if destination:
        if not resolved.parent.is_dir():
            raise ConfigurationError("The destination parent must be an existing directory.")
        if resolved.exists() and not resolved.is_file():
            raise ConfigurationError("The destination must be a regular file.")
        return resolved
    return require_local_file(resolved)


@contextmanager
def _open_database(path: Path, *, writable: bool = False) -> Iterator[sqlite3.Connection]:
    try:
        with path.open("rb") as stream:
            header = stream.read(20)
        if header and not header.startswith(b"SQLite format 3\x00"):
            raise StorageError("The file is not a compatible AutoRecon database.")
        if header and header[18:20] != b"\x01\x01":
            raise StorageError("Database maintenance requires a rollback-journal SQLite file.")
        uri = f"{path.as_uri()}?mode={'rw' if writable else 'ro'}"
        with closing(sqlite3.connect(uri, uri=True, timeout=1.0)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            if connection.execute("PRAGMA journal_mode").fetchone()[0] == "wal":
                raise StorageError("Database maintenance requires a rollback-journal SQLite file.")
            yield connection
    except (OSError, sqlite3.Error):
        raise StorageError("The local database operation could not be completed.") from None


def _create_evidence_schema(connection: sqlite3.Connection) -> None:
    from autorecon.storage.directory_observations import create_directory_table
    from autorecon.storage.scope_review import _SCHEMA, ScopeReview

    # executescript would commit an in-flight migration before executing its statements.
    for statement in _SCHEMA.strip().removesuffix(";").split(";"):
        connection.execute(statement)
    ScopeReview._create_port_observations_table(connection)
    create_directory_table(connection)


def _create_version_one(connection: sqlite3.Connection) -> None:
    from autorecon.storage.assessment_history import create_history_schema
    from autorecon.storage.import_history import create_import_history_schema

    _create_evidence_schema(connection)
    create_history_schema(connection)
    create_import_history_schema(connection)


def _tables(connection: sqlite3.Connection) -> set[str]:
    return {
        name
        for schema, name, kind, *_ in connection.execute("PRAGMA table_list")
        if schema == "main" and kind == "table" and not name.startswith("sqlite_")
    }


def _table_shape(
    connection: sqlite3.Connection, table: str, *, version: int
) -> tuple[dict, set, dict]:
    columns = {
        name: (data_type.upper(), key, required if version else None)
        for name, data_type, key, required in connection.execute(
            'SELECT name, type, pk, "notnull" FROM pragma_table_info(?)', (table,)
        )
    }
    foreign_keys: dict[int, list[tuple]] = {}
    for key, position, target, column, reference, *actions in connection.execute(
        "SELECT * FROM pragma_foreign_key_list(?)", (table,)
    ):
        definition = (position, target, column, reference)
        foreign_keys.setdefault(key, []).append((*definition, *actions) if version else definition)
    indexes = {}
    for name, unique, partial, origin in connection.execute(
        """SELECT name, "unique", partial, origin FROM pragma_index_list(?)
        WHERE origin IN ('c', 'u')""",
        (table,),
    ):
        definition = (
            unique,
            partial,
            tuple(
                connection.execute(
                    "SELECT cid, name, desc, coll, key FROM pragma_index_xinfo(?)", (name,)
                )
            ),
        )
        # SQLite assigns inline UNIQUE constraints an internal index name.
        indexes[(origin, name if origin == "c" else definition)] = definition
    return columns, {tuple(sorted(key)) for key in foreign_keys.values()}, indexes


def _triggers(connection: sqlite3.Connection) -> dict[str, str]:
    return {
        name: " ".join(sql.split())
        for name, sql in connection.execute(
            "SELECT name, sql FROM sqlite_schema WHERE type = 'trigger'"
        )
    }


@cache
def _expected_schema(version: int) -> tuple[dict[str, tuple[dict, set, dict]], dict[str, str]]:
    with closing(sqlite3.connect(":memory:")) as connection:
        if version == 0:
            _create_evidence_schema(connection)
        else:
            _create_version_one(connection)
        tables = {
            table: _table_shape(connection, table, version=version) for table in _tables(connection)
        }
        return tables, _triggers(connection)


def _check_schema(connection: sqlite3.Connection, version: int) -> None:
    expected, triggers = _expected_schema(version)
    present = _tables(connection)
    required = _CORE_TABLES if version == 0 else set(expected)
    if not required <= present or (
        triggers and not triggers.items() <= _triggers(connection).items()
    ):
        raise StorageError("The file is not a compatible AutoRecon database.")
    for table in expected.keys() & present:
        expected_columns, expected_keys, expected_indexes = expected[table]
        columns, keys, indexes = _table_shape(connection, table, version=version)
        if (
            not expected_columns.items() <= columns.items()
            or not expected_keys <= keys
            or (version == DATABASE_VERSION and not expected_indexes.items() <= indexes.items())
        ):
            raise StorageError("The file is not a compatible AutoRecon database.")


def _verify_open(connection: sqlite3.Connection) -> DatabaseStatus:
    version = read_schema_version(connection)
    _check_schema(connection, version)
    if connection.execute("PRAGMA integrity_check(1)").fetchone() != ("ok",):
        raise StorageError("SQLite integrity verification failed.")
    if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise StorageError("SQLite foreign-key verification failed.")
    if connection.execute(
        """SELECT 1 FROM audit_events e JOIN scope_assessments a USING (assessment_id)
           WHERE e.scope_id IS NOT a.scope_id OR e.revision IS NOT a.revision LIMIT 1"""
    ).fetchone():
        raise StorageError("An audit record does not match its pinned assessment scope.")
    if version == DATABASE_VERSION:
        if connection.execute(
            "SELECT 1 FROM import_batches WHERE fingerprint IS NULL LIMIT 1"
        ).fetchone():
            raise StorageError("An import batch is incomplete.")
        for table, kind in _EVIDENCE_KINDS.items():
            if connection.execute(
                f"""SELECT 1 FROM {table} e JOIN import_batches b
                    ON b.batch_id = e.import_batch_id
                    WHERE b.assessment_id IS NOT e.assessment_id OR b.evidence_kind IS NOT ?
                    LIMIT 1""",
                (kind,),
            ).fetchone():
                raise StorageError("An evidence record does not match its import batch.")
        if connection.execute(
            """SELECT 1 FROM audit_events e JOIN import_batches b
                ON b.batch_id = e.import_batch_id
                WHERE b.assessment_id IS NOT e.assessment_id
                OR e.kind IS NOT (b.evidence_kind || '_import') LIMIT 1"""
        ).fetchone():
            raise StorageError("An audit record does not match its import batch.")
    return DatabaseStatus(version)


def database_status(path: Path) -> DatabaseStatus:
    """Inspect version and schema compatibility without writing."""
    with _open_database(_local_path(path)) as connection:
        connection.execute("BEGIN")
        version = read_schema_version(connection)
        _check_schema(connection, version)
        return DatabaseStatus(version)


def verify_database(path: Path) -> DatabaseStatus:
    """Verify compatibility, SQLite integrity, and assessment associations read-only."""
    with _open_database(_local_path(path)) as connection:
        connection.execute("BEGIN")
        return _verify_open(connection)


def _migrate(path: Path, *, fresh: bool = False) -> DatabaseStatus:
    with _open_database(path, writable=True) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        version = read_schema_version(connection)
        if not fresh:
            _verify_open(connection)
        if version == DATABASE_VERSION:
            return DatabaseStatus(version)
        _create_version_one(connection)
        connection.execute(f"PRAGMA user_version={DATABASE_VERSION}")
        connection.execute(
            "INSERT INTO audit_events (occurred_at, kind, allowed, reason) VALUES (?, ?, ?, ?)",
            (
                datetime.now(UTC).isoformat(timespec="microseconds"),
                "database_migration",
                1,
                "schema_v1",
            ),
        )
        return _verify_open(connection)


def _publish_new[Result](path: Path, write: Callable[[Path], Result]) -> Result:
    """Publish a complete same-directory file without replacing any directory entry."""
    scratch: Path | None = None
    try:
        fd, filename = mkstemp(prefix=".autorecon-", suffix=".sqlite3", dir=path.parent)
        scratch = Path(filename)
        os.close(fd)
        result = write(scratch)
        os.link(scratch, path)
        return result
    except FileExistsError:
        raise ConfigurationError("The destination already exists.") from None
    except OSError:
        raise StorageError(
            "Could not publish the database safely to the local destination."
        ) from None
    finally:
        if scratch is not None:
            scratch.unlink(missing_ok=True)


def migrate_database(path: Path) -> DatabaseStatus:
    """Apply the ordered additive migration once, explicitly."""
    database = _local_path(path, destination=True)
    if database.exists():
        return _migrate(database)
    return _publish_new(database, lambda temporary: _migrate(temporary, fresh=True))


def _backup_copy(source: sqlite3.Connection, destination: sqlite3.Connection) -> None:
    deadline = monotonic() + 5

    def check_progress(status: int, _remaining: int, _total: int) -> None:
        if status in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED) and monotonic() >= deadline:
            raise StorageError("The database is busy. Close other connections and retry.")

    source.backup(destination, pages=128, progress=check_progress, sleep=0.05)


def _backup_new(source: sqlite3.Connection, destination: Path) -> DatabaseStatus:
    def write(path: Path) -> DatabaseStatus:
        with _open_database(path, writable=True) as copy:
            _backup_copy(source, copy)
            return _verify_open(copy)

    if destination.exists():
        raise ConfigurationError("The destination already exists.")
    return _publish_new(destination, write)


def backup_database(source: Path, destination: Path) -> DatabaseStatus:
    """Create and verify a consistent SQLite snapshot at a new local path."""
    destination = _local_path(destination, destination=True)
    with _open_database(_local_path(source)) as connection:
        connection.execute("BEGIN")
        _verify_open(connection)
        return _backup_new(connection, destination)


def restore_database(backup: Path, destination: Path, *, confirm: bool = False) -> Path | None:
    """Restore a verified snapshot and protect an existing database with a prior backup."""
    source = _local_path(backup)
    destination = _local_path(destination, destination=True)
    with _open_database(source) as snapshot:
        snapshot.execute("BEGIN")
        _verify_open(snapshot)
        if not destination.exists():
            _backup_new(snapshot, destination)
            return None
        if confirm is not True:
            raise ConfigurationError("Replacing an existing database requires --confirm.")
        if source.samefile(destination):
            raise ConfigurationError("The backup and destination must be different files.")

        with _open_database(destination, writable=True) as current:
            current.execute("PRAGMA locking_mode=EXCLUSIVE")
            current.execute("BEGIN EXCLUSIVE")
            _verify_open(current)
            current.commit()
            # Exclusive locking mode retains the lease across the backup transactions.
            previous = destination.parent / f"autorecon-pre-restore-{uuid4().hex}.sqlite3"
            _backup_new(current, previous)
            _backup_copy(snapshot, current)
            try:
                _verify_open(current)
            except (StorageError, sqlite3.Error):
                with _open_database(previous) as recovery:
                    _backup_copy(recovery, current)
                    _verify_open(current)
                raise StorageError(
                    "Restored content failed verification; the prior data was restored."
                ) from None
            return previous
