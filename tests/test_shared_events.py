import json
import sqlite3
from contextlib import closing
from hashlib import sha256
from importlib import import_module
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from test_dashboard_api import BASE, SHARED, Evidence, evidence
from typer.testing import CliRunner

from autorecon.cli import app
from autorecon.core.exceptions import StorageError
from autorecon.dashboard_api.config import HOST, DashboardConfig
from autorecon.dashboard_api.main import create_app
from autorecon.integrations.tool_checker import ToolResult
from autorecon.storage.database import migrate_database
from autorecon.storage.events import EventJournal
from autorecon.storage.scope_review import ScopeReview

event_evidence = evidence
runner = CliRunner()


def invoke(*args: object):
    return runner.invoke(app, [str(arg) for arg in args])


def recorded(path: Path) -> list[dict]:
    with EventJournal(path).connect() as conn:
        return [
            dict(row)
            for row in conn.execute(
                "SELECT * FROM operational_events ORDER BY recorded_at, event_id"
            )
        ]


@pytest.fixture
def journal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "events.sqlite3"
    monkeypatch.setenv("AUTORECON_EVENT_DB", str(path))
    return path


def test_maintenance_events_success_and_failure(
    event_evidence: Evidence,
    journal: Path,
    tmp_path: Path,
) -> None:
    case = event_evidence
    backup = tmp_path / "backup.sqlite3"
    restored = tmp_path / "restored.sqlite3"
    invalid = tmp_path / "private-bad.sqlite3"
    invalid.write_bytes(b"disposable invalid database")
    for invocation in (
        ("migrate", "--scope-db", case.path),
        ("verify", "--scope-db", case.path),
        ("backup", "--scope-db", case.path, "--destination", backup),
        ("restore", "--scope-db", restored, "--backup", backup),
    ):
        result = invoke("db", *invocation)
        assert result.exit_code == 0, result.output
    for invocation in (
        ("backup", "--scope-db", case.path, "--destination", backup),
        ("restore", "--scope-db", restored, "--backup", invalid, "--confirm"),
        ("verify", "--scope-db", invalid),
        ("migrate", "--scope-db", invalid),
    ):
        assert invoke("db", *invocation).exit_code != 0
    rows = recorded(journal)
    assert len(rows) == 16
    assert {row["operation"] for row in rows if row["outcome"] == "failed"} == {
        "backup",
        "restore",
        "verify_database",
        "migrate",
    }
    assert all(row["assessment_id"] is None for row in rows)
    assert str(tmp_path).encode() not in journal.read_bytes()


def test_import_replay_and_confirmed_rollback(
    event_evidence: Evidence,
    journal: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case = event_evidence
    migrate_database(case.path)
    path = tmp_path / "supplied.jsonl"
    record = {
        "schema_version": 1,
        "assessment_id": str(case.first),
        "scope_revision": 1,
        "observed_at": case.now.isoformat(),
        "source": "fixture",
        "target": SHARED,
        "port": 443,
        "protocol": "tcp",
        "state": "open",
    }
    path.write_text(json.dumps(record) + "\n", encoding="utf8")
    args = (
        "ports",
        "import",
        "--scope-db",
        case.path,
        "--assessment-id",
        case.first,
        "--input",
        path,
        "--authorized",
    )
    for _ in range(2):
        result = invoke(*args)
        assert result.exit_code == 0, result.output
    states = recorded(journal)
    successes = [row for row in states if row["outcome"] == "succeeded"]
    assert len(successes) == 1 and successes[0]["related_id"]
    assert len([row for row in states if row["outcome"] == "started"]) == 2
    assert [row["related_id"] for row in states if row["outcome"] == "replayed"] == [
        successes[0]["related_id"]
    ]
    before = sha256(case.path.read_bytes()).digest()
    path.write_text(json.dumps(record | {"port": 80}) + "\n", encoding="utf8")

    def fail(connection, item, now):
        connection.execute("DELETE FROM port_observations")
        raise RuntimeError("private-marker-should-not-be-recorded")

    monkeypatch.setattr(ScopeReview, "_save_port_observation", staticmethod(fail))
    result = invoke(*args)
    assert result.exit_code == 1
    assert sha256(case.path.read_bytes()).digest() == before
    states = recorded(journal)
    final_attempt = [row for row in states if row["attempt_id"] == states[-1]["attempt_id"]]
    assert [row["outcome"] for row in final_attempt] == ["started", "failed", "rolled_back"]
    assert all(row["related_id"] is None for row in final_attempt)
    assert b"private-marker-should-not-be-recorded" not in journal.read_bytes()
    dry = invoke(*args, "--dry-run")
    assert dry.exit_code == 0, dry.output
    assert recorded(journal) == states


def test_journal_failure_keeps_operation_outcome(
    event_evidence: Evidence,
    journal: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case = event_evidence

    def fail(*args, **kwargs):
        raise OSError("private failure")

    monkeypatch.setattr(EventJournal, "record", fail)
    before = case.path.read_bytes()
    success = invoke("db", "verify", "--scope-db", case.path)
    assert success.exit_code == 0 and success.output.count("could not record") == 1
    failure = invoke("db", "verify", "--scope-db", case.path.with_name("missing"))
    assert failure.exit_code != 0 and failure.output.count("could not record") == 1
    assert case.path.read_bytes() == before and not journal.exists()
    assert "private failure" not in success.output + failure.output


def test_startup_configuration_report_and_dependency_outcomes(
    event_evidence: Evidence,
    journal: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case = event_evidence
    invalid = tmp_path / "broken.yaml"
    invalid.write_text("default_timeout: never-store-this\n", encoding="utf8")
    assert invoke("--config", invalid).exit_code != 0
    assert invoke("config", "validate", "--config", invalid).exit_code != 0
    with closing(sqlite3.connect(case.path)) as conn:
        owner = conn.execute("SELECT operator_id FROM scope_revisions LIMIT 1").fetchone()[0]
    args = (
        "report",
        "generate",
        "--scope-db",
        case.path,
        "--assessment-id",
        case.first,
        "--operator-id",
        owner,
        "--authorized",
        "--format",
        "json",
        "--output-dir",
    )
    result = invoke(*args, tmp_path)
    assert result.exit_code == 0, result.output
    assert invoke(*args, tmp_path / "missing").exit_code != 0
    monkeypatch.setattr(
        import_module("autorecon.commands.tools"),
        "check_tools",
        lambda _: [ToolResult("Nmap", "Unrecognized", "never-store-this")],
    )
    assert invoke("tools").exit_code == 0
    rows = recorded(journal)
    assert {(row["operation"], row["outcome"]) for row in rows} >= {
        ("startup", "failed"),
        ("configuration", "failed"),
        ("generate_report", "succeeded"),
        ("generate_report", "failed"),
        ("dependency", "warning"),
    }
    assert b"never-store-this" not in journal.read_bytes()


def test_notification_transitions_authentication_and_get_only_feed(
    event_evidence: Evidence,
    journal: Path,
) -> None:
    case = event_evidence
    assert invoke("db", "verify", "--scope-db", case.path).exit_code == 0
    assert invoke("db", "verify", "--scope-db", case.path.with_name("missing")).exit_code != 0
    with TestClient(
        create_app(DashboardConfig(case.path, event_db=journal)),
        base_url=BASE,
        client=(HOST, 55_000),
    ) as client:
        endpoint = "/api/events"
        base = {"category": "database", "page_size": 1}
        initial = client.get(endpoint, params=base).json()
        assert initial["total"] == 1
        event = initial["items"][0]
        assert event["provenance"] == "cli" and event["outcome"] == "succeeded"
        assert event["assessment_id"] is None and event["status"] == "new"
        identifier = event["id"]
        args = (identifier, "--scope-db", case.path, "--authorized")
        assert invoke("notifications", "resolve", *args).exit_code != 0
        assert invoke("notifications", "review", *args).exit_code == 0
        assert invoke("notifications", "review", *args).exit_code != 0
        assert invoke("notifications", "resolve", *args).exit_code == 0
        assert "RESOLVED" in invoke("notifications", "status", *args).output
        assert not client.get(endpoint, params=base | {"status": "new"}).json()["items"]
        timeline = client.get(endpoint, params={"source": "cli", "view": "timeline"}).json()
        assert {row["title"] for row in timeline["items"]} >= {
            "Notification reviewed",
            "Notification resolved",
        }
        assert client.post(endpoint, json={}).status_code == 405
        assert not client.get(endpoint, params=base | {"assessment": str(case.second)}).json()[
            "items"
        ]
        scoped = client.get(endpoint, params={"assessment": str(case.first)}).json()["items"][0]
        bad = invoke(
            "notifications",
            "review",
            scoped["id"],
            "--scope-db",
            case.path,
            "--authorized",
            "--operator-id",
            uuid4(),
        )
        assert bad.exit_code != 0


def test_shared_journal_schema_initialization_rolls_back(
    journal: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = import_module("autorecon.storage.events")
    monkeypatch.setattr(module, "_SCHEMA", (*module._SCHEMA, "CREATE NOT A VALID TABLE"))
    with pytest.raises(StorageError), EventJournal(journal).connect(write=True):
        pytest.fail("A partial journal schema must never become writable.")
    with closing(sqlite3.connect(journal)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone() == (0,)
        assert conn.execute("SELECT name FROM sqlite_schema").fetchall() == []
