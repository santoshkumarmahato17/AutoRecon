import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import pytest
import typer
from typer.testing import CliRunner

from autorecon.commands import database as database_cli
from autorecon.core.exceptions import ConfigurationError, StorageError
from autorecon.core.scope import DomainRule, ScopeRules
from autorecon.storage import database
from autorecon.storage.scope_review import ScopeReview


def _seed(path: Path, hostname: str = "old.example.test") -> UUID:
    owner = uuid4()
    store = ScopeReview(path)
    revision = store.approve(
        owner,
        ScopeRules(domains=(DomainRule(name="example.test", include_subdomains=True),)),
        acknowledged=True,
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    assessment = store.open_assessment(revision.scope_id, owner, revision=1, acknowledged=True)
    store.import_hostnames(assessment, "example.test", [hostname], source="test")
    return assessment


def _hosts(path: Path) -> list[str]:
    with closing(sqlite3.connect(path)) as connection:
        return [
            row[0]
            for row in connection.execute(
                "SELECT hostname FROM hostname_findings ORDER BY hostname"
            )
        ]


def test_explicit_migration_preserves_legacy_evidence_and_runs_once(tmp_path: Path) -> None:
    path = tmp_path / "assessment.sqlite3"
    _seed(path)
    original = path.read_bytes()
    assert database.database_status(path).version == 0
    assert database.verify_database(path).version == 0
    assert path.read_bytes() == original

    assert database.migrate_database(path).version == 1
    assert _hosts(path) == ["old.example.test"]
    migrated = path.read_bytes()
    assert database.migrate_database(path).version == 1
    assert database.verify_database(path).version == 1
    assert path.read_bytes() == migrated
    with closing(sqlite3.connect(path)) as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM audit_events "
            "WHERE kind='database_migration' AND reason='schema_v1'"
        ).fetchone() == (1,)


def test_migrate_new_file_and_cli_status(tmp_path: Path) -> None:
    app = typer.Typer()
    app.add_typer(database_cli.app, name="db")
    cli = CliRunner()
    path = tmp_path / "fresh.sqlite3"
    assert not path.exists()
    result = cli.invoke(app, ["db", "migrate", "--scope-db", str(path)])
    assert result.exit_code == 0, result.output
    result = cli.invoke(app, ["db", "status", "--scope-db", str(path)])
    assert result.exit_code == 0
    assert "version 1 of 1" in result.output
    assert "fresh.sqlite3" not in result.output
    assert database.verify_database(path).version == 1


def test_migration_failure_rolls_back_version_and_schema(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "assessment.sqlite3"
    _seed(path)
    original = path.read_bytes()
    real_migrate = database._create_version_one

    def fail_after_create(connection: sqlite3.Connection) -> None:
        real_migrate(connection)
        raise sqlite3.OperationalError("secret migration context")

    monkeypatch.setattr(database, "_create_version_one", fail_after_create)
    with pytest.raises(StorageError, match="could not be completed") as exc:
        database.migrate_database(path)
    assert "secret" not in str(exc.value)
    assert path.read_bytes() == original

    fresh = tmp_path / "fresh.sqlite3"
    with pytest.raises(StorageError, match="could not be completed"):
        database.migrate_database(fresh)
    assert not fresh.exists()


def test_future_version_and_unrelated_sqlite_are_rejected_read_only(tmp_path: Path) -> None:
    future = tmp_path / "future.sqlite3"
    _seed(future)
    with closing(sqlite3.connect(future)) as connection:
        connection.execute("PRAGMA user_version=999")
    original = future.read_bytes()
    for operation in (
        database.database_status,
        database.verify_database,
        database.migrate_database,
    ):
        with pytest.raises(StorageError, match="Unsupported"):
            operation(future)
    assert future.read_bytes() == original

    unrelated = tmp_path / "unrelated.sqlite3"
    with closing(sqlite3.connect(unrelated)) as connection:
        connection.execute("CREATE TABLE some_other_app (value TEXT)")
    before = unrelated.read_bytes()
    with pytest.raises(StorageError, match="compatible AutoRecon database"):
        database.migrate_database(unrelated)
    assert unrelated.read_bytes() == before


def test_foreign_key_and_pinned_audit_verification_is_nonmutating(tmp_path: Path) -> None:
    path = tmp_path / "assessment.sqlite3"
    assessment = _seed(path)
    other_assessment = _seed(path, "second.example.test")
    with closing(sqlite3.connect(path)) as connection, connection:
        row = connection.execute(
            "SELECT scope_id, revision FROM scope_assessments WHERE assessment_id=?",
            (str(other_assessment),),
        ).fetchone()
        connection.execute(
            """INSERT INTO audit_events
               (occurred_at, kind, scope_id, revision, assessment_id, reason)
               VALUES (?, ?, ?, ?, ?, ?)""",
            ("timestamp", "test", *row, str(assessment), "test"),
        )
    original = path.read_bytes()
    with pytest.raises(StorageError, match="pinned assessment scope"):
        database.verify_database(path)
    assert path.read_bytes() == original
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("DELETE FROM audit_events WHERE kind='test'")
        connection.execute(
            "INSERT INTO scope_assessments VALUES (?, ?, 1)", (str(uuid4()), str(uuid4()))
        )
    original = path.read_bytes()
    with pytest.raises(StorageError, match="foreign-key"):
        database.verify_database(path)
    assert path.read_bytes() == original


@pytest.mark.parametrize("constraint", ["unique", "not_null", "trigger_missing", "trigger_changed"])
def test_version_one_schema_requires_its_integrity_constraints(
    tmp_path: Path, constraint: str
) -> None:
    path = tmp_path / "assessment.sqlite3"
    database.migrate_database(path)
    with closing(sqlite3.connect(path)) as connection, connection:
        if constraint.startswith("trigger"):
            connection.execute("DROP TRIGGER scope_assessments_immutable_binding")
            if constraint == "trigger_changed":
                connection.execute(
                    """CREATE TRIGGER scope_assessments_immutable_binding
                    BEFORE UPDATE ON scope_assessments BEGIN SELECT 1; END"""
                )
        else:
            (table_sql,) = connection.execute(
                "SELECT sql FROM sqlite_schema WHERE type = 'table' AND name = 'import_batches'"
            ).fetchone()
            (index_sql,) = connection.execute(
                """SELECT sql FROM sqlite_schema
                WHERE type = 'index' AND name = 'import_batches_assessment_time'"""
            ).fetchone()
            if constraint == "unique":
                modified = table_sql.replace(
                    ",\n            UNIQUE "
                    "(assessment_id, scope_revision, evidence_kind, context, fingerprint)",
                    "",
                )
            else:
                modified = table_sql.replace("imported_at TEXT NOT NULL", "imported_at TEXT")
            assert modified != table_sql
            connection.execute("DROP TABLE import_batches")
            connection.execute(modified)
            connection.execute(index_sql)
    original = path.read_bytes()
    with pytest.raises(StorageError, match="compatible AutoRecon database"):
        database.verify_database(path)
    assert path.read_bytes() == original


@pytest.mark.parametrize("table", ["hostname_observations", "audit_events", None])
def test_verify_refuses_misclassified_links_and_unfinished_batches(
    tmp_path: Path, table: str | None
) -> None:
    path = tmp_path / "assessment.sqlite3"
    assessment = _seed(path)
    database.migrate_database(path)
    ScopeReview(path).import_hostnames(
        assessment, "example.test", ["later.example.test"], source="test"
    )
    with closing(sqlite3.connect(path)) as connection, connection:
        batch_id = str(uuid4())
        connection.execute(
            """INSERT INTO import_batches
            (batch_id, assessment_id, scope_revision, evidence_kind, imported_at, context,
             fingerprint) VALUES (?, ?, 1, 'port', ?, '{}', ?)""",
            (
                batch_id,
                str(assessment),
                datetime.now(UTC).isoformat(),
                "1" * 64 if table else None,
            ),
        )
        if table is not None:
            connection.execute(
                f"UPDATE {table} SET import_batch_id = ? WHERE import_batch_id IS NOT NULL",
                (batch_id,),
            )
    original = path.read_bytes()
    expected = "does not match its import batch" if table else "import batch is incomplete"
    with pytest.raises(StorageError, match=expected):
        database.verify_database(path)
    assert path.read_bytes() == original


def test_backup_uses_committed_snapshot_and_will_not_overwrite(tmp_path: Path) -> None:
    path = tmp_path / "assessment.sqlite3"
    assessment = _seed(path)
    copy = tmp_path / "backup.sqlite3"
    with closing(sqlite3.connect(path)) as writer, writer:
        writer.execute(
            "INSERT INTO hostname_findings VALUES (?, ?, ?)",
            (str(assessment), "uncommitted.example.test", "timestamp"),
        )
        assert database.backup_database(path, copy).version == 0
        assert _hosts(copy) == ["old.example.test"]
        assert database.verify_database(copy).version == 0
    assert _hosts(path) == ["old.example.test", "uncommitted.example.test"]
    original = copy.read_bytes()
    with pytest.raises(ConfigurationError, match="already exists"):
        database.backup_database(path, copy)
    assert copy.read_bytes() == original


def test_restore_new_and_confirmed_existing_with_verified_recovery(tmp_path: Path) -> None:
    backup = tmp_path / "restored.sqlite3"
    _seed(backup, "new.example.test")
    database.migrate_database(backup)
    destination = tmp_path / "destination.sqlite3"
    assert database.restore_database(backup, destination) is None
    assert database.verify_database(destination).version == 1
    assert _hosts(destination) == ["new.example.test"]

    current = tmp_path / "current.sqlite3"
    _seed(current)
    original = current.read_bytes()
    with pytest.raises(ConfigurationError, match="--confirm"):
        database.restore_database(backup, current)
    assert current.read_bytes() == original
    previous = database.restore_database(backup, current, confirm=True)
    assert previous is not None and previous.parent == current.parent
    assert previous.name.startswith("autorecon-pre-restore-")
    assert database.verify_database(previous).version == 0
    assert _hosts(previous) == ["old.example.test"]
    assert database.verify_database(current).version == 1
    assert _hosts(current) == ["new.example.test"]


def test_restore_refuses_invalid_source_and_active_destination(tmp_path: Path) -> None:
    current = tmp_path / "current.sqlite3"
    _seed(current)
    original = current.read_bytes()
    bad = tmp_path / "invalid.sqlite3"
    bad.write_text("not a database", encoding="utf-8")
    with pytest.raises(StorageError, match="compatible AutoRecon database"):
        database.restore_database(bad, current, confirm=True)
    assert current.read_bytes() == original

    backup = tmp_path / "backup.sqlite3"
    _seed(backup, "new.example.test")
    with closing(sqlite3.connect(current)) as connection:
        connection.execute("BEGIN IMMEDIATE")
        with pytest.raises(StorageError, match="could not be completed"):
            database.restore_database(backup, current, confirm=True)
    assert not list(tmp_path.glob("autorecon-pre-restore-*.sqlite3"))
    assert current.read_bytes() == original


def test_interrupted_restore_keeps_current_database_and_recovery_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    current = tmp_path / "current.sqlite3"
    backup = tmp_path / "backup.sqlite3"
    _seed(current)
    _seed(backup, "new.example.test")
    original = current.read_bytes()
    actual_backup = database._backup_copy
    calls = 0

    def interrupt_second(source: sqlite3.Connection, destination: sqlite3.Connection) -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            actual_backup(source, destination)
            return

        def abort(status: int, _remaining: int, _total: int) -> None:
            assert status == sqlite3.SQLITE_OK
            raise StorageError("Copy interrupted.")

        source.backup(destination, pages=1, progress=abort)

    monkeypatch.setattr(database, "_backup_copy", interrupt_second)
    with pytest.raises(StorageError, match="Copy interrupted"):
        database.restore_database(backup, current, confirm=True)
    assert current.read_bytes() == original
    [previous] = tmp_path.glob("autorecon-pre-restore-*.sqlite3")
    assert _hosts(previous) == ["old.example.test"]
