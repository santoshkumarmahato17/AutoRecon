import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from autorecon.core.exceptions import ConfigurationError, StorageError
from autorecon.core.scope import DomainRule, ScopeRules
from autorecon.storage.database import migrate_database
from autorecon.storage.scope_review import ScopeReview

NOW = datetime(2026, 12, 10, 12, tzinfo=UTC)
HOST = "app.example.test"
ORIGIN = f"https://{HOST}"


@pytest.fixture
def assessment(tmp_path: Path) -> tuple[Path, ScopeReview, UUID, UUID]:
    database = tmp_path / "assessment.sqlite3"
    store = ScopeReview(database, clock=lambda: NOW)
    operator = uuid4()
    scope = store.approve(
        operator,
        ScopeRules(
            domains=(DomainRule(name="example.test", include_subdomains=True),),
            networks=("192.0.2.0/24",),
            web_origins=(ORIGIN,),
        ),
        acknowledged=True,
        expires_at=NOW + timedelta(days=1),
    )
    first = store.open_assessment(scope.scope_id, operator, revision=1, acknowledged=True)
    second = store.open_assessment(scope.scope_id, operator, revision=1, acknowledged=True)
    store.import_hostnames(first, "example.test", (HOST,), source="legacy")
    migrate_database(database)
    return database, store, first, second


def http_record(**changes: object) -> str:
    return json.dumps(
        {
            "hostname": HOST,
            "scheme": "https",
            "outcome": "reachable",
            "http_status": 200,
            "observed_at": NOW.isoformat(),
            "dns_answers": ["192.0.2.1"],
            "expected_ip": "192.0.2.1",
            "observed_peer": "192.0.2.1",
        }
        | changes
    )


def supplied(assessment_id: UUID, **fields: object) -> str:
    return json.dumps(
        {
            "schema_version": 1,
            "assessment_id": str(assessment_id),
            "scope_revision": 1,
            "observed_at": NOW.isoformat(),
            "source": "inventory",
        }
        | fields
    )


def rows(path: Path, sql: str):
    with closing(sqlite3.connect(path)) as connection:
        return connection.execute(sql).fetchall()


def test_all_types_link_new_evidence_and_redacted_audit(
    assessment: tuple[Path, ScopeReview, UUID, UUID],
) -> None:
    database, store, assessment_id, _ = assessment
    options = {"workers": 4, "queue_size": 2}
    store.import_hostnames(assessment_id, "example.test", iter((HOST,)), source="new", **options)
    store.import_http_observations(
        assessment_id,
        "example.test",
        iter((http_record(), "private malformed row")),
        source="inventory",
        **options,
    )
    store.import_port_observations(
        assessment_id,
        [supplied(assessment_id, target=HOST, port=443, protocol="tcp", state="open")],
        **options,
    )
    store.import_directory_observations(
        assessment_id,
        [supplied(assessment_id, target_url=ORIGIN, path="/docs")],
        **options,
    )

    assert rows(database, "SELECT COUNT(*) FROM import_batches") == [(4,)]
    assert rows(
        database, "SELECT import_batch_id FROM hostname_observations WHERE source = 'legacy'"
    ) == [(None,)]
    for kind in ("hostname", "http", "port", "directory"):
        assert rows(
            database,
            f"""
            SELECT b.evidence_kind, b.assessment_id, b.scope_revision
            FROM {kind}_observations o JOIN import_batches b ON b.batch_id = o.import_batch_id
        """,
        ) == [(kind, str(assessment_id), 1)]
    assert rows(
        database, "SELECT COUNT(*) FROM audit_events WHERE import_batch_id IS NOT NULL"
    ) == [(5,)]
    stored = rows(
        database, "SELECT rejection_reasons FROM import_batches WHERE evidence_kind='http'"
    )
    assert json.loads(stored[0][0]) == {"invalid_http_observation": 1}
    assert "private malformed row" not in repr(rows(database, "SELECT * FROM import_batches"))


def test_exact_retry_is_idempotent_and_changed_http_batches_keep_append_semantics(
    assessment: tuple[Path, ScopeReview, UUID, UUID],
) -> None:
    database, store, first, second = assessment
    record = http_record()
    original = store.import_http_observations(first, "example.test", [record], source="inventory")
    before = store.audit_events()
    replay = store.import_http_observations(
        first,
        "EXAMPLE.TEST",
        iter([record]),
        source="inventory",
        workers=3,
    )
    assert original == replay
    assert before == store.audit_events()
    assert len(store.http_observations(first)) == 1

    store.import_http_observations(
        first,
        "example.test",
        [record, http_record(http_status=403)],
        source="inventory",
    )
    store.import_hostnames(second, "example.test", [HOST], source="inventory")
    store.import_http_observations(second, "example.test", [record], source="inventory")
    assert [item.http_status for item in store.http_observations(first)] == [200, 200, 403]
    assert [item.http_status for item in store.http_observations(second)] == [200]
    assert rows(database, "SELECT COUNT(*) FROM import_batches WHERE evidence_kind = 'http'") == [
        (3,)
    ]


def test_empty_replay_dry_run_and_failed_input_leave_history_consistent(
    assessment: tuple[Path, ScopeReview, UUID, UUID],
) -> None:
    database, store, assessment_id, _ = assessment
    before = database.read_bytes()
    store.import_directory_observations(assessment_id, [], dry_run=True)
    assert database.read_bytes() == before
    empty = store.import_directory_observations(assessment_id, [])
    assert empty == store.import_directory_observations(assessment_id, [])
    assert rows(database, "SELECT COUNT(*) FROM import_batches") == [(1,)]

    def interrupted():
        yield supplied(assessment_id, target_url=ORIGIN, path="/docs")
        raise ConfigurationError("Simulated input failure.")

    after_empty = database.read_bytes()
    with pytest.raises(ConfigurationError, match="Simulated input failure"):
        store.import_directory_observations(assessment_id, interrupted())
    assert database.read_bytes() == after_empty


@pytest.mark.parametrize("kind", ["port", "directory"])
def test_versioned_retry_preserves_typed_summary_and_evidence(
    assessment: tuple[Path, ScopeReview, UUID, UUID], kind: str
) -> None:
    database, store, assessment_id, _ = assessment
    if kind == "port":
        record = supplied(assessment_id, target=HOST, port=443, protocol="tcp", state="open")
        import_records = store.import_port_observations
    else:
        record = supplied(assessment_id, target_url=ORIGIN, path="/docs")
        import_records = store.import_directory_observations
    original = import_records(assessment_id, [record])
    before = database.read_bytes()
    retry = import_records(assessment_id, iter([record]), workers=2, queue_size=1)
    assert retry == original
    assert retry.assessment_id == assessment_id
    assert retry.sources == ("inventory",)
    assert database.read_bytes() == before


def test_batch_failure_rolls_back_and_pinned_binding_is_immutable(
    assessment: tuple[Path, ScopeReview, UUID, UUID],
) -> None:
    database, store, assessment_id, _ = assessment
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute(
            """CREATE TRIGGER fail_batch_audit BEFORE INSERT ON audit_events
            WHEN NEW.kind = 'directory_import' AND NEW.allowed = 0
            BEGIN SELECT RAISE(ABORT, 'injected failure'); END"""
        )
        with pytest.raises(sqlite3.IntegrityError, match="binding is immutable"):
            connection.execute("UPDATE scope_assessments SET revision=2")
    before = database.read_bytes()
    with pytest.raises(StorageError):
        store.import_directory_observations(
            assessment_id,
            [supplied(assessment_id, target_url=ORIGIN, path="/docs"), "invalid"],
        )
    assert database.read_bytes() == before
