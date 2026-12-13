import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from typer.testing import CliRunner

from autorecon.cli import app
from autorecon.core.exceptions import AuthorizationError, ConfigurationError, StorageError
from autorecon.core.scope import DomainRule, ScopeRules
from autorecon.storage.assessment_history import AssessmentHistory, AssessmentState
from autorecon.storage.database import migrate_database
from autorecon.storage.scope_review import ScopeReview

NOW = datetime(2026, 12, 10, 12, tzinfo=UTC)
HOST = "app.example.test"
PARENT = "example.test"


@dataclass
class Clock:
    now: datetime = NOW

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture
def assessment(
    tmp_path: Path,
) -> tuple[Path, Clock, ScopeReview, AssessmentHistory, UUID, UUID, UUID, UUID]:
    database = tmp_path / "scope.sqlite3"
    clock = Clock()
    store = ScopeReview(database, clock=clock)
    history = AssessmentHistory(database, clock=clock)
    owner, other_owner = uuid4(), uuid4()
    rules = ScopeRules(domains=(DomainRule(name=PARENT, include_subdomains=True),))
    scope = store.approve(owner, rules, acknowledged=True, expires_at=NOW + timedelta(days=1))
    other_scope = store.approve(
        other_owner, rules, acknowledged=True, expires_at=NOW + timedelta(days=1)
    )
    first = store.open_assessment(scope.scope_id, owner, revision=1, acknowledged=True)
    second = store.open_assessment(other_scope.scope_id, other_owner, revision=1, acknowledged=True)
    migrate_database(database)
    return database, clock, store, history, owner, first, other_owner, second


def test_history_authorization_pagination_and_isolation(assessment) -> None:
    database, _, store, history, owner, first, other_owner, second = assessment
    store.import_hostnames(first, PARENT, (HOST,), source="owner-fixture")
    store.import_hostnames(second, PARENT, ("other.example.test",), source="other-fixture")
    before = database.read_bytes()

    with pytest.raises(AuthorizationError):
        history.list_assessments(owner, acknowledged=False)
    with pytest.raises(AuthorizationError):
        history.list_assessments(owner, acknowledged=True, assessment_id=second)
    with pytest.raises(AuthorizationError):
        history.list_imports(first, other_owner, acknowledged=True)
    with pytest.raises(AuthorizationError):
        history.transition(first, other_owner, AssessmentState.CANCELLED, acknowledged=True)
    with pytest.raises(ConfigurationError):
        history.list_assessments(owner, acknowledged=True, limit=101)
    assert history.list_assessments(owner, acknowledged=True, offset=1) == ()
    (row,) = history.list_assessments(owner, acknowledged=True, limit=1)
    assert (row.assessment_id, row.operator_id, row.scope_revision) == (first, owner, 1)
    assert row.state == AssessmentState.ACTIVE
    assert row.created_at == NOW
    assert row.counts == (1, 0, 0, 0)
    (batch,) = history.list_imports(first, owner, acknowledged=True)
    assert batch.assessment_id == first
    assert batch.scope_revision == 1
    assert batch.sources == ("owner-fixture",)
    assert database.read_bytes() == before


@pytest.mark.parametrize("closed", [AssessmentState.COMPLETED, AssessmentState.CANCELLED])
def test_assessment_closes_then_archives_without_losing_evidence(assessment, closed) -> None:
    database, clock, store, history, owner, first, _, second = assessment
    store.import_hostnames(first, PARENT, (HOST,), source="fixture")
    with pytest.raises(ConfigurationError):
        history.transition(first, owner, AssessmentState.ARCHIVED, acknowledged=True)
    with pytest.raises(AuthorizationError):
        history.transition(first, owner, closed, acknowledged=False)
    clock.now += timedelta(days=2)
    assert history.transition(first, owner, closed, acknowledged=True) == closed
    with pytest.raises(ConfigurationError):
        history.transition(first, owner, AssessmentState.ACTIVE, acknowledged=True)
    with pytest.raises(ConfigurationError):
        history.transition(first, owner, closed, acknowledged=True)
    clock.now += timedelta(seconds=1)
    assert history.transition(first, owner, AssessmentState.ARCHIVED, acknowledged=True) == (
        AssessmentState.ARCHIVED
    )
    with pytest.raises(ConfigurationError):
        history.transition(first, owner, closed, acknowledged=True)

    before = database.read_bytes()
    observations = store.hostname_observations(first)
    assert len(observations) == 1
    assert observations[0].hostname == HOST
    assert store.hostname_observations(second) == ()
    (row,) = history.list_assessments(owner, acknowledged=True, assessment_id=first)
    assert row.state == AssessmentState.ARCHIVED
    assert row.changed_at == clock.now
    assert row.counts == (1, 0, 0, 0)
    assert len(history.list_imports(first, owner, acknowledged=True)) == 1
    assert database.read_bytes() == before
    states = [
        event.reason for event in store.audit_events() if event.kind == "assessment_lifecycle"
    ]
    assert states == [f"assessment_{closed.value}", "assessment_archived"]


@pytest.mark.parametrize(
    "state", [AssessmentState.COMPLETED, AssessmentState.CANCELLED, AssessmentState.ARCHIVED]
)
def test_closed_assessment_rejects_imports_and_write_audited_reviews(assessment, state) -> None:
    database, _, store, history, owner, first, _, _ = assessment
    if state == AssessmentState.ARCHIVED:
        history.transition(first, owner, AssessmentState.COMPLETED, acknowledged=True)
    history.transition(first, owner, state, acknowledged=True)
    before = database.read_bytes()
    operations = (
        lambda: store.import_hostnames(first, PARENT, (HOST,), source="fixture"),
        lambda: store.import_http_observations(first, PARENT, ("{}",), source="fixture"),
        lambda: store.import_port_observations(first, ("{}",)),
        lambda: store.import_directory_observations(first, ("{}",)),
        lambda: store.review_target(first, HOST),
    )
    for operation in operations:
        with pytest.raises(AuthorizationError):
            operation()
    assert database.read_bytes() == before


def test_cli_exposes_read_only_history_and_protects_cleanup(assessment) -> None:
    database, clock, store, history, owner, first, other_owner, second = assessment
    store.import_hostnames(first, PARENT, (HOST,), source="fixture")
    store.review_target(first, HOST)
    store.review_target(second, HOST)
    clock.now += timedelta(days=100)
    store.review_target(first, HOST)
    history.transition(first, owner, AssessmentState.COMPLETED, acknowledged=True)
    history.transition(first, owner, AssessmentState.ARCHIVED, acknowledged=True)

    args = [
        "--scope-db",
        str(database),
        "--assessment-id",
        str(first),
        "--operator-id",
        str(owner),
        "--authorized",
    ]
    before = database.read_bytes()
    result = CliRunner().invoke(app, ["db", "history", *args])
    assert result.exit_code == 0, result.output
    assert "archived" in result.output
    result = CliRunner().invoke(app, ["db", "imports", *args])
    assert result.exit_code == 0, result.output
    assert "Sources fixture" in result.output
    assert history.cleanup_audit(first, owner, acknowledged=True) == 1
    with pytest.raises(ConfigurationError):
        history.cleanup_audit(first, owner, acknowledged=True, execute=True)
    assert database.read_bytes() == before
    assert history.cleanup_audit(first, owner, acknowledged=True, execute=True, confirm=True) == 1
    with pytest.raises(AuthorizationError):
        history.cleanup_audit(second, other_owner, acknowledged=True, execute=True, confirm=True)
    events = store.audit_events()
    assert any(event.kind == "target" and event.assessment_id == str(second) for event in events)
    assert (
        sum(event.kind == "target" and event.assessment_id == str(first) for event in events) == 1
    )
    assert any(event.kind == "hostname_import" for event in events)
    assert events[-1].reason == "assessment_audit_cleanup"
    assert events[-1].removed_count == 1


def test_cleanup_rolls_back_if_audit_insert_fails(assessment) -> None:
    database, clock, store, history, owner, first, _, _ = assessment
    store.review_target(first, HOST)
    clock.now += timedelta(days=100)
    history.transition(first, owner, AssessmentState.CANCELLED, acknowledged=True)
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute(
            """CREATE TRIGGER fail_cleanup_audit BEFORE INSERT ON audit_events
            WHEN NEW.reason = 'assessment_audit_cleanup'
            BEGIN SELECT RAISE(ABORT, 'fixture audit failed'); END"""
        )
    before = database.read_bytes()
    with pytest.raises(StorageError):
        history.cleanup_audit(first, owner, acknowledged=True, execute=True, confirm=True)
    assert database.read_bytes() == before
    assert history.cleanup_audit(first, owner, acknowledged=True) == 1
