import json
import sqlite3
from contextlib import closing
from datetime import timedelta
from hashlib import sha256
from pathlib import Path
from uuid import UUID

import pytest
from test_dashboard_api import FRONTEND, SHARED, Evidence, evidence, make_client

from autorecon.config import MonitoringSettings, load_settings
from autorecon.dashboard_api.database import ReadOnlyDatabase
from autorecon.dashboard_api.monitoring import MonitoringQuery, read_monitoring
from autorecon.storage.assessment_history import AssessmentHistory, AssessmentState
from autorecon.storage.database import migrate_database
from autorecon.storage.scope_review import ScopeReview

monitoring_evidence = evidence


def test_monitoring_batch_replay_rules_and_scoped_filters(monitoring_evidence: Evidence) -> None:
    case = monitoring_evidence
    migrate_database(case.path)
    store = ScopeReview(case.path, clock=lambda: case.now)
    item = {
        "schema_version": 1,
        "assessment_id": str(case.first),
        "scope_revision": 1,
        "observed_at": case.now.isoformat(),
        "source": "monitoring-fixture",
        "target": SHARED,
        "port": 443,
        "protocol": "tcp",
        "state": "open",
    }
    valid = json.dumps(item)
    invalid = json.dumps(item | {"port": 0})
    first = store.import_port_observations(case.first, [valid, valid, invalid])
    assert store.import_port_observations(case.first, [valid, valid, invalid]) == first
    rejected = store.import_port_observations(case.first, [invalid])
    assert rejected.rejected == 1
    before = sha256(case.path.read_bytes()).digest()
    stored = ReadOnlyDatabase(case.path)
    query = MonitoringQuery.model_validate({"assessment": case.first, "source": "batch"})
    config = MonitoringSettings()
    readings = read_monitoring(stored, query, config, now=case.now)
    assert readings == read_monitoring(stored, query, config, now=case.now)
    assert {event.rule_id for event in readings.items} == {
        "duplicate_evidence",
        "import_partial",
        "import_recorded",
        "rejection_rate",
        "invalid_evidence",
        "import_rejected",
    }
    assert len({event.id for event in readings.items}) == readings.total
    with closing(sqlite3.connect(case.path)) as conn:
        batch_ids = conn.execute(
            "SELECT batch_id FROM import_batches WHERE assessment_id=? AND evidence_kind='port'",
            (str(case.first),),
        ).fetchall()
    assert len(batch_ids) == 2
    assert {str(event.batch_id) for event in readings.items} == {row[0] for row in batch_ids}
    assert readings.counts["error"] == 1
    with make_client(case.path) as client:
        params = {
            "assessment": str(case.first),
            "category": "evidence",
            "severity": "warning",
            "source": "batch",
            "page_size": 1,
        }
        response = client.get("/api/events", params=params)
        assert response.status_code == 200, response.text
        page = response.json()
        assert page["total"] >= 4 and len(page["items"]) == 1
        second_page = client.get("/api/events", params=params | {"page": 2}).json()
        assert page["items"][0]["id"] != second_page["items"][0]["id"]
        assert (
            client.get("/api/events", params=params | {"assessment": str(case.second)}).json()[
                "total"
            ]
            == 0
        )
        assert client.get("/api/events", params=params | {"q": "duplicate"}).json()["total"] == 1
        assert client.post("/api/events", json={}).status_code == 405
        assert (
            client.get("/api/events", headers={"Origin": "http://127.0.0.1:9999"}).status_code
            == 403
        )
        assert (
            client.get(
                "/api/events", params={"start": "2024-01-01", "end": "2025-01-01"}
            ).status_code
            == 422
        )
        assert client.get("/api/events", params={"page_size": "101"}).status_code == 422
        assert client.get("/api/events", params={"q": "z" * 121}).status_code == 422
        assert client.get("/api/events/rules").status_code == 200
    assert sha256(case.path.read_bytes()).digest() == before


def test_approval_deadline_status_and_identity(monitoring_evidence: Evidence) -> None:
    case = monitoring_evidence
    database = ReadOnlyDatabase(case.path)
    query = MonitoringQuery.model_validate({"assessment": case.first, "source": "approval"})
    config = MonitoringSettings(notification_approval_days=2)
    prior = read_monitoring(database, query, config, now=case.now - timedelta(days=4))
    soon = read_monitoring(database, query, config, now=case.now).items[0]
    expired = read_monitoring(database, query, config, now=case.now + timedelta(days=3)).items[0]
    assert prior.total == 0
    assert soon.status == "new" and soon.rule_id == "approval_expiring"
    assert expired.status == "expired" and expired.rule_id == "approval_expired"
    assert (soon.timestamp, soon.id) == (expired.timestamp, expired.id)
    assert soon.timestamp_kind == "deadline"


def test_health_remains_visible_when_database_cannot_be_opened() -> None:
    with make_client(None, FRONTEND) as client:
        response = client.get("/api/events", headers={"Origin": FRONTEND})
        assert response.status_code == 200
        assert response.json()["database_status"] == "not_configured"
        assert response.json()["items"] == []


def test_lifecycle_and_bounded_audit_projection_redacts_unknown_columns(
    monitoring_evidence: Evidence,
) -> None:
    case = monitoring_evidence
    migrate_database(case.path)
    hidden = "private-marker-never-display"
    with closing(sqlite3.connect(case.path)) as conn, conn:
        owner = conn.execute(
            "SELECT operator_id FROM scope_revisions WHERE scope_id=? AND revision=1",
            (str(case.scope),),
        ).fetchone()[0]
        conn.executemany(
            """INSERT INTO audit_events
               (occurred_at, kind, scope_id, revision, assessment_id, reason)
               VALUES (?, ?, ?, 1, ?, ?)""",
            [(case.now.isoformat(), hidden, str(case.scope), str(case.first), hidden)] * 600,
        )
    lifecycle = AssessmentHistory(case.path, clock=lambda: case.now + timedelta(minutes=1))
    assert (
        lifecycle.transition(
            case.first,
            UUID(owner),
            AssessmentState.COMPLETED,
            acknowledged=True,
        )
        == AssessmentState.COMPLETED
    )
    with make_client(case.path) as client:
        result = client.get(
            "/api/events", params={"assessment": str(case.first), "source": "audit"}
        )
        assert result.status_code == 200, result.text
        assert result.json()["limited"] is True
        assert "assessment_completed" in {item["rule_id"] for item in result.json()["items"]}
        assert hidden not in result.text
        timeline = client.get(
            "/api/events",
            params={"assessment": str(case.first), "view": "timeline", "source": "audit"},
        ).json()
        assert timeline["total"] == 501
        assert len(timeline["items"]) == 25
        approvals = client.get(
            "/api/events", params={"assessment": str(case.first), "source": "approval"}
        )
        assert approvals.json()["total"] == 0


def test_monitoring_configuration_uses_application_precedence(tmp_path: Path) -> None:
    config = tmp_path / "monitoring.yaml"
    config.write_text("notification_refresh_seconds: 45\n", encoding="utf8")
    assert load_settings(config, environ={}).notification_refresh_seconds == 45
    settings = load_settings(config, environ={"AUTORECON_NOTIFICATION_REFRESH_SECONDS": "75"})
    assert settings.notification_refresh_seconds == 75
    settings = load_settings(
        config,
        environ={"AUTORECON_NOTIFICATION_REFRESH_SECONDS": "75"},
        overrides={"notification_refresh_seconds": 30},
    )
    assert settings.notification_refresh_seconds == 30


@pytest.mark.parametrize("value", [True, 0, 14, 301, 60.5])
def test_notification_refresh_bounds(value: object) -> None:
    with pytest.raises(ValueError):
        MonitoringSettings.model_validate({"notification_refresh_seconds": value})
