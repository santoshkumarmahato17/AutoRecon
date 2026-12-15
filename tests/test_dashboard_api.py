import json
import os
import socket
import sqlite3
import subprocess
import sys
from base64 import b64decode
from contextlib import ExitStack, closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from time import monotonic, sleep
from unittest.mock import Mock
from urllib.request import ProxyHandler, build_opener
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient

from autorecon import __version__
from autorecon.core.scope import DomainRule, ScopeRules
from autorecon.dashboard_api import main
from autorecon.dashboard_api.config import DEFAULT_PORT, HOST, DashboardConfig
from autorecon.dashboard_api.database import ReadOnlyDatabase
from autorecon.dashboard_api.schemas import utc_text
from autorecon.reporting.export import verify_report
from autorecon.storage.assessment_history import AssessmentHistory, AssessmentState
from autorecon.storage.database import DATABASE_VERSION, migrate_database
from autorecon.storage.scope_review import RevisionReason, ScopeReview

BASE = f"http://{HOST}:{DEFAULT_PORT}"
FRONTEND = "http://127.0.0.1:4172"
SHARED = "shared.example.test"
NONE = "none.example.test"
OFFLINE = "offline.example.test"
SECRET = "sample-secret-that-must-not-be-returned"


@dataclass(frozen=True)
class Evidence:
    path: Path
    first: UUID
    second: UUID
    scope: UUID
    now: datetime


@pytest.fixture
def evidence(tmp_path: Path) -> Evidence:
    path = tmp_path / "private-assessment.sqlite3"
    now = datetime.now(UTC)
    clock = Mock(return_value=now - timedelta(minutes=10))
    store = ScopeReview(path, clock=clock)
    owner = uuid4()
    rules = ScopeRules(
        domains=(DomainRule(name="example.test", include_subdomains=True),),
        networks=("192.0.2.0/24",),
        web_origins=(f"https://{SHARED}", f"http://{OFFLINE}"),
    )
    expiry = now + timedelta(days=1)
    scope = store.approve(owner, rules, acknowledged=True, expires_at=expiry)
    first = store.open_assessment(scope.scope_id, owner, revision=1, acknowledged=True)
    clock.return_value = now
    summary = store.import_hostnames(
        first, "example.test", (SHARED, NONE, OFFLINE, "elsewhere.test"), source="inventory"
    )
    assert summary.accepted == 3 and summary.rejected == 1
    store.import_hostnames(first, "example.test", ("SHARED.Example.Test.",), source="secondary")

    def reachable(status: int, observed_at: datetime) -> str:
        return json.dumps(
            {
                "hostname": SHARED,
                "scheme": "https",
                "outcome": "reachable",
                "observed_at": observed_at.isoformat(),
                "http_status": status,
                "dns_answers": ["192.0.2.10"],
                "expected_ip": "192.0.2.10",
                "observed_peer": "192.0.2.10",
                "final_url": f"https://{SHARED}/private?token={SECRET}",
                "metadata": {
                    "content_type": f"text/html; token={SECRET}",
                    "title": SECRET,
                    "server": SECRET,
                    "tls_valid": True,
                    "response_time_ms": 13.25,
                },
            }
        )

    summary = store.import_http_observations(
        first,
        "example.test",
        (
            reachable(403, now - timedelta(minutes=2)),
            reachable(503, now - timedelta(minutes=1)),
            json.dumps(
                {
                    "hostname": OFFLINE,
                    "scheme": "http",
                    "outcome": "unreachable",
                    "observed_at": now.isoformat(),
                    "error_category": "connection_refused",
                }
            ),
        ),
        source="file",
    )
    assert (summary.reachable, summary.unreachable) == (2, 1)
    store.revise(
        scope.scope_id,
        owner,
        rules,
        previous_revision=1,
        acknowledged=True,
        expires_at=expiry,
        reason=RevisionReason.SCOPE_CHANGED,
    )
    second = store.open_assessment(scope.scope_id, owner, revision=2, acknowledged=True)
    store.import_hostnames(
        second, "example.test", (SHARED, "only-second.example.test"), source="file"
    )
    assert (
        store.import_http_observations(
            second, "example.test", (reachable(200, now),), source="secondary"
        ).reachable
        == 1
    )
    store.revise(
        scope.scope_id,
        owner,
        rules,
        previous_revision=2,
        acknowledged=True,
        expires_at=expiry,
        reason=RevisionReason.SCOPE_CHANGED,
    )
    return Evidence(path, first, second, scope.scope_id, now)


def make_client(db: Path | None, origin: str | None = None) -> TestClient:
    return TestClient(
        main.create_app(DashboardConfig(db, frontend_origin=origin)),
        base_url=BASE,
        client=(HOST, 50_000),
        follow_redirects=False,
    )


def url(assessment: UUID, view: str) -> str:
    return f"/api/assessments/{assessment}/{view}"


def test_dashboard_report_exports_match_preview_and_verify(
    evidence: Evidence, tmp_path: Path
) -> None:
    endpoint = f"/api/intelligence/{evidence.first}/report"
    params = {"report_type": "technical"}
    unchanged = sha256(evidence.path.read_bytes()).digest()
    with make_client(evidence.path, FRONTEND) as client:
        preview = client.get(endpoint, params=params)
        assert preview.status_code == 200, preview.text
        assert SECRET not in preview.text
        metadata = preview.json()["metadata"]
        token = metadata["snapshot_sha256"]
        assert metadata["assessment_id"] == str(evidence.first)
        assert metadata["scope_revision"] == 1
        for format_ in ("json", "csv", "html", "pdf"):
            response = client.get(
                endpoint, params=params | {"format": format_, "expected_snapshot": token}
            )
            assert response.status_code == 200, response.text
            bundle = response.json()
            filename = bundle["filename"]
            assert filename == f"report.{format_}"
            artifact = b64decode(bundle["content_base64"], validate=True)
            assert SECRET.encode() not in artifact
            assert bundle["metadata"]["snapshot_sha256"] == token
            assert bundle["metadata"]["report_id"] == metadata["report_id"]
            folder = tmp_path / format_
            folder.mkdir()
            (folder / filename).write_bytes(artifact)
            (folder / "manifest.json").write_text(
                json.dumps({key: bundle[key] for key in ("metadata", "artifact_sha256")}),
                encoding="utf-8",
            )
            assert verify_report(folder) == token
        assert client.get(endpoint, params={"format": "all"}).status_code == 422
        assert client.get(endpoint, params={"output": "../../outside"}).status_code == 422
        assert client.post(endpoint).status_code == 405
        assert (
            client.get(endpoint, headers={"Origin": "https://foreign.example.test"}).status_code
            == 403
        )
    assert sha256(evidence.path.read_bytes()).digest() == unchanged
    ScopeReview(evidence.path, clock=lambda: evidence.now).import_hostnames(
        evidence.first, "example.test", ["after-preview.example.test"], source="report-check"
    )
    with make_client(evidence.path) as client:
        stale = client.get(endpoint, params=params | {"format": "json", "expected_snapshot": token})
        assert stale.status_code == 409
        assert stale.json()["error"]["code"] == "snapshot_changed"


def test_health_ready_and_no_mutations(evidence: Evidence) -> None:
    before = evidence.path.read_bytes()
    with make_client(evidence.path) as client:
        response = client.get("/api/health")
        assert response.status_code == 200
        assert response.json() == {
            "status": "ok",
            "database_status": "ready",
            "read_only": True,
            "api_version": __version__,
        }
        assert response.headers["cache-control"] == "no-store"
        assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            rejected = client.request(method, "/api/health")
            assert rejected.status_code == 405 and rejected.headers["allow"] == "GET"
        for path in ("/docs", "/redoc", "/openapi.json", "/api/scan", "/api/approve"):
            assert client.get(path).status_code == 404
    assert evidence.path.read_bytes() == before


def test_missing_wal_and_incompatible_databases_are_not_changed(tmp_path: Path) -> None:
    missing = tmp_path / "missing.sqlite3"
    with make_client(None) as client:
        assert client.get("/api/health").json()["database_status"] == "not_configured"
    with make_client(missing) as client:
        health = client.get("/api/health")
        assert health.status_code == 503 and health.json()["database_status"] == "unavailable"
        assert missing.name not in health.text and client.get("/api/assessments").status_code == 503
    assert not missing.exists()

    incompatible = tmp_path / "unrelated.sqlite3"
    with closing(sqlite3.connect(incompatible)) as conn, conn:
        conn.execute("CREATE TABLE unrelated (id)")
    original = incompatible.read_bytes()
    with make_client(incompatible) as client:
        assert client.get("/api/health").json()["database_status"] == "incompatible"
    assert incompatible.read_bytes() == original

    wal = tmp_path / "wal.sqlite3"
    ScopeReview(wal)
    with closing(sqlite3.connect(wal)) as conn:
        assert conn.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
        conn.execute("CREATE TABLE wal_marker (id)")
        files = [wal, Path(f"{wal}-wal"), Path(f"{wal}-shm")]
        before = [sha256(file.read_bytes()).digest() for file in files]
        with make_client(wal) as client:
            assert client.get("/api/health").json()["database_status"] == "incompatible"
        assert [sha256(file.read_bytes()).digest() for file in files] == before


def test_dashboard_accepts_migrated_evidence_and_rejects_future_versions(
    evidence: Evidence,
) -> None:
    migrate_database(evidence.path)
    original = evidence.path.read_bytes()
    with make_client(evidence.path) as client:
        assert client.get("/api/health").json()["database_status"] == "ready"
        assert client.get("/api/assessments").status_code == 200
    assert evidence.path.read_bytes() == original

    with closing(sqlite3.connect(evidence.path)) as conn, conn:
        conn.execute(f"PRAGMA user_version={DATABASE_VERSION + 1}")
    future = evidence.path.read_bytes()
    with make_client(evidence.path) as client:
        assert client.get("/api/health").json()["database_status"] == "incompatible"
        assert client.get("/api/assessments").status_code == 503
    assert evidence.path.read_bytes() == future


def test_asset_inventory_provenance_history_and_redaction(evidence: Evidence) -> None:
    migrate_database(evidence.path)
    store = ScopeReview(evidence.path, clock=lambda: evidence.now)
    common = {
        "schema_version": 1,
        "assessment_id": str(evidence.first),
        "scope_revision": 1,
        "observed_at": evidence.now.isoformat(),
        "source": "survey",
    }
    assert (
        store.import_port_observations(
            evidence.first,
            [
                json.dumps(
                    common | {"target": target, "port": 443, "protocol": "tcp", "state": state}
                )
                for target, state in [
                    (SHARED, "open"),
                    (SHARED, "closed"),
                    ("192.0.2.15", "unknown"),
                ]
            ],
        ).accepted
        == 3
    )
    assert (
        store.import_directory_observations(
            evidence.first,
            [json.dumps(common | {"target_url": f"https://{SHARED}", "path": "/docs"})],
        ).accepted
        == 1
    )
    original = evidence.path.read_bytes()
    with make_client(evidence.path, FRONTEND) as client:
        path = f"/api/intelligence/{evidence.first}/assets"
        response = client.get(path, params={"page_size": 100})
        assert response.status_code == 200, response.text
        data = response.json()
        nodes = {item["value"]: item for item in data["items"]}
        assert {item["type"] for item in nodes.values()} == {
            "domain",
            "hostname",
            "ip",
            "url",
            "port",
            "directory",
        }
        assert "192.0.2.15" in nodes and "192.0.2.10" not in nodes
        assert "only-second.example.test" not in nodes and SECRET not in response.text
        assert {item["type"] for item in data["relationships"]} == {
            "domain_hostname",
            "host_url",
            "host_port",
            "url_http",
            "url_directory",
        }
        edge = next(item for item in data["relationships"] if item["type"] == "url_directory")
        assert edge["evidence"]["batch_id"] and edge["evidence"]["source"] == "survey"
        assert edge["assessment_id"] == str(evidence.first) and edge["scope_revision"] == 1
        assert edge["destination_id"] == nodes[f"https://{SHARED}:443/docs"]["id"]
        linked = client.get(
            path.removesuffix("assets") + "evidence", params={"record": edge["evidence"]["id"]}
        )
        assert linked.json()["items"] == [edge["evidence"]]
        hostname_evidence = next(
            item["evidence"]
            for item in data["relationships"]
            if item["type"] == "domain_hostname" and item["evidence"]["kind"] == "hostname"
        )
        assert (
            client.get(
                path.removesuffix("assets") + "evidence", params={"record": hostname_evidence["id"]}
            ).json()["total"]
            == 1
        )

        port = nodes[f"{SHARED} / 443 TCP"]
        assert port["observation_count"] == 2
        assert client.get(path, params={"q": SHARED, "exact": True}).json()["items"] == [
            nodes[SHARED]
        ]
        assert client.get(
            path,
            params={
                "q": "sha",
                "asset_type": "port",
                "source": "survey",
                "start": evidence.now.date().isoformat(),
            },
        ).json()["items"] == [port]
        assert (
            client.get(path, params={"relationship": "url_directory", "page_size": 1}).json()[
                "total"
            ]
            == 2
        )
        assert client.get(path, params={"validation": "rejected"}).json()["total"] == 0
        assert client.get(path, params={"q": "' OR 1=1--"}).json()["total"] == 0
        detail = client.get(f"{path}/{port['id']}").json()
        assert {item["code"] for item in detail["insights"]} >= {
            "different_reported_port_states",
            "single_source_relationships",
        }
        assert detail["audit"] and len(detail["evidence"]) == 2
        second = f"/api/intelligence/{evidence.second}/assets"
        assert client.get(f"{second}/{port['id']}").status_code == 404
        history = client.get(
            f"{path}/{nodes[SHARED]['id']}/history", params={"comparison": str(evidence.second)}
        ).json()
        assert history["presence"] == "both" and history["observations_changed"]
        assert (
            history["selected_only_relationships"] >= 1 and history["comparison"]["revision"] == 2
        )
        assert any(
            item["relationship"]["type"] == "host_port" for item in history["selected_examples"]
        )
        assert client.get(path, params={"page_size": 101}).status_code == 422
        assert (
            client.get(path, headers={"Origin": "https://foreign.example.test"}).status_code == 403
        )
        assert client.post(path).status_code == 405
    assert evidence.path.read_bytes() == original


def test_asset_graph_bounds_large_evidence_window(evidence: Evidence) -> None:
    count = 1100
    with sqlite3.connect(evidence.path) as conn:
        rows = [
            (str(evidence.first), f"asset-{index}.example.test", utc_text(evidence.now))
            for index in range(count)
        ]
        conn.executemany("INSERT INTO hostname_findings VALUES (?, ?, ?)", rows)
        conn.executemany(
            "INSERT INTO hostname_observations VALUES (?, ?, 'bulk', ?, ?)",
            [(assessment, host, host, timestamp) for assessment, host, timestamp in rows],
        )
    with make_client(evidence.path) as client:
        url = f"/api/intelligence/{evidence.first}/assets"
        page = client.get(url, params={"source": "bulk"}).json()
        assert (
            page["truncated"]
            and page["evidence_total"] == count
            and page["evidence_reviewed"] == 1000
        )
        assert len(page["items"]) == 25 and len(page["relationships"]) <= 100
        assert (
            client.get(url, params={"source": "bulk", "page": 2}).json()["items"] != page["items"]
        )
        tail = client.get(url, params={"source": "bulk", "window": 2}).json()
        assert tail["evidence_window"] == 2 and tail["evidence_reviewed"] == 100
        assert client.get(url, params={"window": 0}).status_code == 422


def test_malformed_and_unreadable_paths_are_redacted(
    evidence: Evidence, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    malformed = tmp_path / "malformed-private.sqlite3"
    content = b"invalid sqlite contents"
    malformed.write_bytes(content)
    with make_client(malformed) as client:
        health = client.get("/api/health")
        assert health.status_code == 503
        assert health.json()["database_status"] == "incompatible"
        assert malformed.name not in health.text
    assert malformed.read_bytes() == content
    with make_client(tmp_path) as client:
        assert client.get("/api/health").json()["database_status"] == "unavailable"

    original = evidence.path.read_bytes()
    with monkeypatch.context() as patch:
        patch.setattr(Path, "open", Mock(side_effect=PermissionError("private assessment path")))
        with make_client(evidence.path) as client:
            result = client.get("/api/assessments")
            assert result.status_code == 503
            assert result.json()["error"]["code"] == "unavailable"
            assert "private" not in result.text
    assert evidence.path.read_bytes() == original


def test_reader_rejects_writes_attach_and_unsafe_pragmas(
    evidence: Evidence, tmp_path: Path
) -> None:
    original = evidence.path.read_bytes()
    attached = tmp_path / "attached.sqlite3"
    with ReadOnlyDatabase(evidence.path).connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM scope_assessments").fetchone()[0] == 2
        for sql, params in (
            ("CREATE TABLE forbidden(id)", ()),
            ("INSERT INTO hostname_findings VALUES ('', '', '')", ()),
            ("UPDATE scope_assessments SET revision=99", ()),
            ("DELETE FROM audit_events", ()),
            ("ATTACH DATABASE ? AS forbidden", (str(attached),)),
            ("PRAGMA query_only=OFF", ()),
            ("SELECT operator_id FROM scope_revisions", ()),
        ):
            with pytest.raises(sqlite3.DatabaseError):
                conn.execute(sql, params)
        conn.set_authorizer(None)
        assert conn.execute("PRAGMA query_only").fetchone()[0] == 1
        assert conn.execute("PRAGMA trusted_schema").fetchone()[0] == 0
        conn.execute("PRAGMA query_only=OFF")
        with pytest.raises(sqlite3.OperationalError) as write_failure:
            conn.execute("DELETE FROM audit_events")
        assert write_failure.value.sqlite_errorcode == sqlite3.SQLITE_READONLY
    assert evidence.path.read_bytes() == original and not attached.exists()


def test_assessments_and_overview_use_pinned_scope_and_real_counts(evidence: Evidence) -> None:
    with make_client(evidence.path) as client:
        page = client.get("/api/assessments", params={"page_size": 1, "sort": "approved_at"}).json()
        assert (page["page_size"], page["total"], len(page["items"])) == (1, 2, 1)
        assert page["items"][0]["revision"] == 2
        assert page["items"][0]["assessment_started_at"]
        assert all(page["items"][0][key] is None for key in ("target", "status", "created_at"))
        assert (
            client.get("/api/assessments", params={"scope_status": "expired"}).json()["total"] == 0
        )

        response = client.get(url(evidence.first, "overview"), params={"days": 7})
        assert response.status_code == 200, response.text
        overview = response.json()
        assert overview["scope_id"] == str(evidence.scope)
        assert overview["revision"] == overview["assessment"]["revision"] == 1
        assert [row["revision"] for row in overview["scope"]["history"]] == [1]
        assert overview["totals"] == {
            "accepted_hostnames": 3,
            "hostname_rejection_decisions": 1,
            "http_observations": 3,
            "hostnames_with_http": 2,
            "hostnames_without_http": 1,
            "audit_events": 9,
        }
        assert overview["http_response_counts"] == {
            "1xx": 0,
            "2xx": 0,
            "3xx": 0,
            "4xx": 1,
            "5xx": 1,
        }
        assert overview["endpoint_outcomes"] == {"reachable": 1, "unreachable": 1, "failed": 0}
        assert len(overview["daily_counts"]) == 7
        assert overview["hostname_sources"][0] == {"source": "inventory", "hostname_count": 3}
        assert "operator_id" not in response.text
        other = client.get(url(evidence.second, "overview")).json()
        assert [row["revision"] for row in other["scope"]["history"]] == [2, 1]
        assert other["http_response_counts"]["2xx"] == 1


def test_status_families_sum_exact_codes_and_keep_latest_endpoint_outcomes(
    evidence: Evidence,
) -> None:
    timestamp = evidence.now.isoformat(timespec="microseconds")
    with closing(sqlite3.connect(evidence.path)) as conn, conn:
        conn.executemany(
            """INSERT INTO http_observations
               (assessment_id, hostname, scheme, port, outcome, http_status,
                observed_at, imported_at, source, metadata)
               VALUES (?, ?, 'https', 443, ?, ?, ?, ?, 'fixture', '{}')""",
            [
                (str(evidence.first), SHARED, outcome, status, timestamp, timestamp)
                for outcome, status in (
                    ("reachable", 401),
                    ("reachable", 403),
                    ("reachable", 500),
                    ("failed", None),
                )
            ],
        )
    with make_client(evidence.path) as client:
        overview = client.get(url(evidence.first, "overview")).json()
        assert overview["revision"] == 1
        assert overview["http_response_counts"] == {
            "1xx": 0,
            "2xx": 0,
            "3xx": 0,
            "4xx": 3,
            "5xx": 2,
        }
        assert overview["totals"]["http_observations"] == 7
        assert overview["endpoint_outcomes"] == {"reachable": 0, "unreachable": 1, "failed": 1}
        observations = client.get(url(evidence.first, "observations")).json()
        assert sorted(
            row["http_status"] for row in observations["items"] if row["http_status"]
        ) == [401, 403, 403, 500, 503]
        other = client.get(url(evidence.second, "overview")).json()
        assert other["revision"] == 2 and other["totals"]["http_observations"] == 1
        assert other["http_response_counts"] == dict.fromkeys(("1xx", "3xx", "4xx", "5xx"), 0) | {
            "2xx": 1
        }
        assert other["endpoint_outcomes"] == {"reachable": 1, "unreachable": 0, "failed": 0}

    with closing(sqlite3.connect(evidence.path)) as conn, conn:
        conn.execute(
            "DELETE FROM http_observations WHERE assessment_id = ?", (str(evidence.first),)
        )
    with make_client(evidence.path) as client:
        empty = client.get(url(evidence.first, "overview")).json()
        assert empty["totals"]["http_observations"] == 0
        assert not any(empty["http_response_counts"].values())
        assert not any(empty["endpoint_outcomes"].values())


def _seed_browser_evidence(evidence: Evidence) -> UUID:
    store = ScopeReview(evidence.path)
    owner = uuid4()
    scope = store.approve(
        owner,
        ScopeRules(domains=(DomainRule(name="example.test", include_subdomains=True),)),
        acknowledged=True,
        expires_at=evidence.now + timedelta(days=1),
    )
    third = store.open_assessment(scope.scope_id, owner, revision=1, acknowledged=True)
    store.import_hostnames(
        third, "example.test", (SHARED, "only-third.example.test"), source="third"
    )
    timestamp = utc_text(evidence.now)
    first, scope_id = str(evidence.first), str(evidence.scope)
    names = [f"release-{number:03}.example.test" for number in range(101)]
    with closing(sqlite3.connect(evidence.path)) as conn, conn:
        conn.execute("PRAGMA foreign_keys=ON")
        conn.executemany(
            "INSERT INTO hostname_findings VALUES (?, ?, ?)",
            [(first, name, timestamp) for name in names],
        )
        conn.executemany(
            "INSERT INTO hostname_observations VALUES (?, ?, 'release', ?, ?)",
            [(first, name, name, timestamp) for name in names],
        )
        conn.executemany(
            """INSERT INTO http_observations
               (assessment_id, hostname, scheme, port, outcome, http_status,
                observed_at, imported_at, source, metadata)
               VALUES (?, ?, 'https', 443, 'reachable', ?, ?, ?, 'release', ?)""",
            [
                (
                    first,
                    names[0],
                    500 if index == 0 else 503,
                    timestamp,
                    timestamp,
                    json.dumps({"title": SECRET, "server": SECRET, "response_time_ms": 12.5}),
                )
                for index in range(101)
            ],
        )
        conn.executemany(
            """INSERT INTO audit_events
               (occurred_at, kind, scope_id, revision, assessment_id, allowed, reason)
               VALUES (?, 'peer', ?, 1, ?, 0, 'peer_mismatch')""",
            [(timestamp, scope_id, first)] * 101,
        )
        conn.executemany(
            """INSERT INTO audit_events
               (occurred_at, kind, scope_id, revision, assessment_id, allowed, reason)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            [
                (timestamp, "target", str(scope.scope_id), 1, str(third), 0, "invalid_target"),
                (timestamp, "target", str(scope.scope_id), 1, first, 0, "unapproved_origin"),
                (timestamp, "target", scope_id, 2, first, 0, "unapproved_destination"),
                (timestamp, SECRET, scope_id, 1, first, None, SECRET),
            ],
        )
    return third


def _listener_ports() -> tuple[int, int]:
    with socket.socket() as api, socket.socket() as browser:
        api.bind((HOST, 0))
        browser.bind((HOST, 0))
        return api.getsockname()[1], browser.getsockname()[1]


def _serve_for_test(
    stack: ExitStack, command: list[str], ready_url: str, cwd: Path, env: dict[str, str]
) -> None:
    process = subprocess.Popen(command, cwd=cwd, env=env)

    def stop() -> None:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)

    stack.callback(stop)
    opener = build_opener(ProxyHandler({}))
    deadline = monotonic() + 25
    while process.poll() is None and monotonic() < deadline:
        try:
            with opener.open(ready_url, timeout=1) as response:
                if response.status == 200:
                    return
        except OSError:
            sleep(0.2)
    pytest.fail(f"Local release test service could not start at {ready_url}")


@pytest.mark.skipif(
    os.environ.get("AUTORECON_DASHBOARD_LIVE") != "1",
    reason="Set AUTORECON_DASHBOARD_LIVE=1 to launch the production build and a local browser",
)
def test_dashboard_live_release(evidence: Evidence, tmp_path: Path) -> None:
    third = _seed_browser_evidence(evidence)
    db_hash = sha256(evidence.path.read_bytes()).digest()
    api_port, frontend_port = _listener_ports()
    api, frontend = (f"http://{HOST}:{port}" for port in (api_port, frontend_port))
    repository = Path(__file__).resolve().parents[1]
    dashboard = repository / "dashboard"
    bundle = tmp_path / "dist"
    env = dict(os.environ, VITE_API_BASE_URL=api)
    vite = ["node", "node_modules/vite/bin/vite.js"]
    subprocess.run([*vite, "build", "--outDir", str(bundle)], cwd=dashboard, env=env, check=True)
    with ExitStack() as stack:
        _serve_for_test(
            stack,
            [
                sys.executable,
                "-m",
                "autorecon.dashboard_api",
                "--database",
                str(evidence.path),
                "--port",
                str(api_port),
                "--frontend-origin",
                frontend,
            ],
            f"{api}/api/health",
            repository,
            env,
        )
        _serve_for_test(
            stack,
            [*vite, "preview", "--outDir", str(bundle), "--port", str(frontend_port)],
            frontend,
            dashboard,
            env,
        )
        subprocess.run(
            [
                "node",
                "tests/liveWorkflow.mjs",
                frontend,
                api,
                str(evidence.first),
                str(evidence.second),
                str(third),
            ],
            cwd=dashboard,
            env=env,
            check=True,
            timeout=120,
        )
    assert sha256(evidence.path.read_bytes()).digest() == db_hash
    assert not list(evidence.path.parent.glob(f"{evidence.path.name}-*"))


def test_hostnames_filter_page_and_detail_with_assessment_isolation(evidence: Evidence) -> None:
    with make_client(evidence.path) as client:
        endpoint = url(evidence.first, "hostnames")
        page = client.get(endpoint, params={"page_size": 2, "page": 2, "direction": "asc"}).json()
        assert page["total"] == 3 and page["items"][0]["hostname"] == SHARED
        assert page["items"][0]["sources_preview"] == ["inventory", "secondary"]
        assert page["items"][0]["provenance_count"] == 2
        filtered = client.get(endpoint, params={"source": "secondary", "q": "SHAR"}).json()
        assert filtered["revision"] == 1 and filtered["total"] == 1
        missing = client.get(endpoint, params={"has_observation": "false"}).json()
        assert missing["items"][0]["hostname"] == NONE
        assert missing["items"][0]["http_observation_count"] == 0
        assert missing["items"][0]["latest_http_observed_at"] is None
        assert client.get(endpoint, params={"decision": "rejected"}).json()["items"] == []
        response = client.get(endpoint + "/SHARED.example.test.", params={"page_size": 1})
        assert response.status_code == 200
        detail = response.json()
        assert detail["revision"] == 1 and detail["hostname"]["validation_decision"] == "accepted"
        assert detail["provenance"]["total"] == detail["observations"]["total"] == 2
        assert detail["observations"]["items"][0]["http_status"] == 503
        assert detail["related_audit_events"] is None
        assert client.get(endpoint + "/only-second.example.test").status_code == 404
        other = client.get(url(evidence.second, f"hostnames/{SHARED}")).json()
        assert other["revision"] == 2 and other["observations"]["total"] == 1


def test_observations_filters_and_metadata_redaction(evidence: Evidence) -> None:
    with make_client(evidence.path) as client:
        endpoint = url(evidence.first, "observations")
        for status in (403, 503):
            response = client.get(
                endpoint,
                params={
                    "http_status": status,
                    "tls_status": "valid",
                    "scheme": "https",
                    "from": (evidence.now - timedelta(hours=1)).isoformat(),
                    "to": (evidence.now + timedelta(hours=1)).isoformat(),
                },
            )
            assert response.status_code == 200, response.text
            row = response.json()["items"][0]
            assert (row["http_status"], row["outcome"]) == (status, "reachable")
            assert row["metadata"] == {
                "content_type": "text/html",
                "tls_valid": True,
                "tls_expires_at": None,
                "response_time_ms": 13.25,
            }
            assert row["final_origin"] == f"https://{SHARED}:443"
            assert SECRET not in response.text
        offline = client.get(endpoint, params={"tls_status": "not_applicable"}).json()["items"]
        assert [(row["hostname"], row["outcome"], row["http_status"]) for row in offline] == [
            (OFFLINE, "unreachable", None)
        ]
        assert client.get(endpoint, params={"hostname": NONE}).json()["total"] == 0
        assert (
            client.get(endpoint, params={"status_family": "4xx", "http_status": 503}).json()[
                "total"
            ]
            == 0
        )


def test_audit_filters_and_unrecognized_reason_redaction(evidence: Evidence) -> None:
    with closing(sqlite3.connect(evidence.path)) as conn, conn:
        conn.execute(
            """INSERT INTO audit_events
            (occurred_at, kind, scope_id, revision, assessment_id, reason)
            VALUES (?, ?, ?, 1, ?, ?)""",
            (evidence.now.isoformat(), SECRET, str(evidence.scope), str(evidence.first), SECRET),
        )
    with make_client(evidence.path) as client:
        endpoint = url(evidence.first, "audit")
        response = client.get(
            endpoint,
            params={
                "kind": "hostname_import",
                "decision": "denied",
                "revision": 1,
                "reason": "outside_scope",
            },
        )
        assert response.status_code == 200
        assert (
            response.json()["total"] == 1
            and response.json()["items"][0]["reason"] == "outside_scope"
        )
        assert client.get(endpoint, params={"revision": 2}).status_code == 404
        redacted = client.get(endpoint, params={"decision": "unrecorded"})
        assert redacted.json()["total"] == 1
        assert redacted.json()["items"][0]["reason"] == "unrecognized"
        assert SECRET not in redacted.text


def test_audit_lists_and_filters_port_and_directory_imports(evidence: Evidence) -> None:
    store = ScopeReview(evidence.path, clock=lambda: evidence.now)
    migrate_database(evidence.path)
    context = {
        "schema_version": 1,
        "assessment_id": str(evidence.first),
        "scope_revision": 1,
        "observed_at": evidence.now.isoformat(),
        "source": "fixture",
    }
    port = json.dumps(context | {"target": SHARED, "port": 443, "protocol": "tcp", "state": "open"})
    directory = json.dumps(context | {"target_url": f"https://{SHARED}", "path": "/docs"})
    assert store.import_port_observations(evidence.first, [port, port]).accepted == 1
    assert store.import_directory_observations(evidence.first, [directory, directory]).accepted == 1
    with make_client(evidence.path) as client:
        endpoint = url(evidence.first, "audit")
        for kind, reason, duplicate in (
            ("port_import", "port_observation_accepted", "duplicate_port_observation"),
            (
                "directory_import",
                "directory_observation_accepted",
                "duplicate_directory_observation",
            ),
        ):
            response = client.get(endpoint, params={"kind": kind})
            assert response.status_code == 200
            assert {(event["kind"], event["reason"]) for event in response.json()["items"]} == {
                (kind, reason),
                (kind, duplicate),
            }
            filtered = client.get(endpoint, params={"kind": kind, "reason": reason})
            assert filtered.status_code == 200
            assert filtered.json()["total"] == 1
            assert filtered.json()["items"][0]["allowed"] is True


@pytest.mark.parametrize(
    ("view", "params"),
    [
        ("hostnames", {"sort": "hostname DESC; SELECT 1"}),
        ("hostnames", {"page_size": 101}),
        ("hostnames", {"database": SECRET}),
        ("observations", {"tls_status": "foo"}),
        ("observations", {"http_status": 99}),
        ("observations", {"from": "2025-01-01T00:00:00", "to": "2025-01-02T00:00:00Z"}),
        ("observations", {"from": "2025-01-01T00:00:00Z", "to": "2027-01-01T00:00:00Z"}),
        ("overview", {"days": 60}),
        ("audit", {"reason": SECRET}),
    ],
)
def test_query_validation_errors_are_bounded_and_redacted(
    evidence: Evidence, view: str, params: dict[str, str | int]
) -> None:
    with make_client(evidence.path) as client:
        result = client.get(url(evidence.first, view), params=params)
        assert result.status_code == 422, result.text
        assert result.json()["error"]["code"] == "invalid_input"
        assert SECRET not in result.text


def test_missing_resources_and_sql_text_is_used_as_data(evidence: Evidence) -> None:
    with make_client(evidence.path) as client:
        response = client.get(url(evidence.first, "hostnames"), params={"q": "%' OR 1=1 --"})
        assert response.status_code == 200 and response.json()["total"] == 0
        assert client.get(f"/api/assessments/{SECRET}/overview").status_code == 422
        for view in ("overview", "hostnames", f"hostnames/{SHARED}", "observations", "audit"):
            assert client.get(url(uuid4(), view)).status_code == 404
        assert client.get(url(evidence.first, "hostnames/:")).status_code == 422


def test_local_http_cors_and_fixed_listener(
    evidence: Evidence, monkeypatch: pytest.MonkeyPatch
) -> None:
    with make_client(evidence.path, FRONTEND) as client:
        health = client.get("/api/health", headers={"Origin": FRONTEND})
        assert health.headers["access-control-allow-origin"] == FRONTEND
        assert "access-control-allow-credentials" not in health.headers
        preflight = client.options(
            "/api/health", headers={"Origin": FRONTEND, "Access-Control-Request-Method": "GET"}
        )
        assert preflight.status_code == 200
        rejected_preflight = client.options(
            "/api/health", headers={"Origin": FRONTEND, "Access-Control-Request-Method": "POST"}
        )
        assert rejected_preflight.status_code == 400
        assert rejected_preflight.json()["error"]["code"] == "invalid_preflight"
        for headers in (
            {"Origin": "https://example.test"},
            {"Origin": "null"},
            {"Sec-Fetch-Site": "cross-site"},
        ):
            response = client.get("/api/health", headers=headers)
            assert (
                response.status_code == 403
                and "access-control-allow-origin" not in response.headers
            )
        assert client.get("/api/health", headers={"Host": "attacker.test"}).status_code == 400
        assert client.get("/api/health", headers={"Host": "127.0.0.1:1111"}).status_code == 400
    with TestClient(main.create_app(), base_url=BASE, client=("192.0.2.7", 50_000)) as remote:
        assert remote.get("/api/health").status_code == 403
    with pytest.raises(ValueError):
        DashboardConfig(frontend_origin="http://0.0.0.0:4172")
    run = Mock()
    monkeypatch.setattr(main.uvicorn, "run", run)
    monkeypatch.setattr("sys.argv", ["dashboard_api"])
    main.main()
    assert run.call_args.kwargs["host"] == HOST
    assert run.call_args.kwargs["proxy_headers"] is False
    assert run.call_args.kwargs["access_log"] is False


def test_intelligence_legacy_counts_and_scoped_evidence(evidence: Evidence) -> None:
    original = evidence.path.read_bytes()
    with make_client(evidence.path) as client:
        first_url = f"/api/intelligence/{evidence.first}"
        first = client.get(first_url)
        assert first.status_code == 200, first.text
        summary = first.json()
        assert summary["revision"] == 1 and summary["state"] is None
        assert summary["counts"] == {
            "hostnames": 3,
            "http": 3,
            "ports": 0,
            "directories": 0,
            "batches": 0,
            "accepted": 6,
            "rejected": 1,
            "duplicates": 1,
            "invalid": 0,
        }
        assert summary["assessments"]["unknown"] == 2
        assert summary["http_status"] == {"2xx": 0, "3xx": 0, "4xx": 1, "5xx": 1, "other": 1}
        assert summary["approved_domains"] == [{"name": "example.test", "include_subdomains": True}]
        assert summary["created_at"] and summary["latest_activity"]
        events = summary["timeline"]
        assert [row["timestamp"] for row in events] == sorted(
            [row["timestamp"] for row in events], reverse=True
        )
        assert {row["batch_id"] for row in events} == {None}
        assert not summary["timeline_limited"]

        path = first_url + "/evidence"
        all_rows = client.get(path, params={"page_size": 2})
        assert all_rows.status_code == 200, all_rows.text
        assert all_rows.json()["total"] == 7
        second_page = client.get(path, params={"page_size": 2, "page": 2}).json()
        assert len(second_page["items"]) == 2
        assert {item["id"] for item in all_rows.json()["items"]}.isdisjoint(
            item["id"] for item in second_page["items"]
        )
        only_http = client.get(path, params={"kind": "http", "status": 403, "q": SHARED}).json()
        assert only_http["total"] == 1
        assert only_http["items"][0]["origin"] == f"https://{SHARED}:443"
        assert only_http["items"][0]["validation_status"] == "accepted"
        assert SECRET not in str(only_http)
        assert client.get(path, params={"kind": "port"}).json()["total"] == 0
        assert client.get(path, params={"validation": "rejected"}).json()["total"] == 0
        assert client.get(path, params={"q": "' OR 1=1 --"}).json()["total"] == 0
        assert client.get(path, params={"q": "only-second"}).json()["total"] == 0
        assert (
            client.get(
                f"/api/intelligence/{evidence.second}/evidence", params={"q": "only-second"}
            ).json()["total"]
            == 1
        )
        assert client.get(path, params={"end": "2020-01-01"}).json()["total"] == 0
        assert client.get(path, params={"kind": "garbage"}).status_code == 422
        assert client.get(path, params={"page_size": 101}).status_code == 422
        assert (
            client.get(path, params={"start": "2020-01-01", "end": "2022-01-01"}).status_code == 422
        )
        assert client.get(f"/api/intelligence/{uuid4()}/evidence").status_code == 404
        assert client.post(path).status_code == 405
        health = client.get("/api/system/health").json()
        assert health["schema_version"] == 0 and health["integrity"] is None
        assert health["counts"]["assessments"] == 2 and health["size_bytes"] == len(original)
        assert str(evidence.path) not in str(health)
    assert evidence.path.read_bytes() == original


def test_intelligence_migrated_batches_lifecycle_and_redaction(evidence: Evidence) -> None:
    migrate_database(evidence.path)
    store = ScopeReview(evidence.path, clock=lambda: evidence.now)
    for assessment in (evidence.first, evidence.second):
        context = {
            "schema_version": 1,
            "assessment_id": str(assessment),
            "scope_revision": 1 if assessment == evidence.first else 2,
            "observed_at": evidence.now.isoformat(),
            "source": "recorded",
        }
        port = json.dumps(
            context | {"target": SHARED, "port": 443, "protocol": "tcp", "state": "open"}
        )
        directory = json.dumps(
            context
            | {
                "target_url": f"https://{SHARED}",
                "path": f"/token/{SECRET}",
                "reported_status_code": 302,
            }
        )
        assert store.import_port_observations(assessment, [port]).accepted == 1
        assert (
            store.import_directory_observations(assessment, [directory, "this-is-invalid"]).accepted
            == 1
        )
    with closing(sqlite3.connect(evidence.path)) as connection:
        operator = UUID(
            connection.execute(
                "SELECT operator_id FROM scope_revisions WHERE scope_id = ? AND revision = 1",
                (str(evidence.scope),),
            ).fetchone()[0]
        )
    AssessmentHistory(evidence.path, clock=lambda: evidence.now).transition(
        evidence.first, operator, AssessmentState.COMPLETED, acknowledged=True
    )
    original = evidence.path.read_bytes()
    with make_client(evidence.path, FRONTEND) as client:
        first_path = f"/api/intelligence/{evidence.first}"
        summary_response = client.get(first_path)
        assert summary_response.status_code == 200, summary_response.text
        summary = summary_response.json()
        assert summary["state"] == "completed"
        assert summary["assessments"] == {
            "active": 1,
            "completed": 1,
            "archived": 0,
            "cancelled": 0,
            "unknown": 0,
            "total": 2,
        }
        assert summary["counts"]["batches"] == 2 and summary["counts"]["invalid"] == 1
        assert summary["port_states"]["open"] == 1 and summary["directory_status"]["3xx"] == 1
        assert any(item["imports"] == 2 for item in summary["activity"])
        assert any(item["reason"] == "assessment_completed" for item in summary["timeline"])
        matching = client.get(first_path + "/evidence", params={"kind": "directory", "status": 302})
        assert matching.status_code == 200, matching.text
        assert SECRET not in matching.text
        record = matching.json()["items"][0]
        assert record["normalized"] == "[redacted]" and record["origin"] == f"https://{SHARED}:443"
        assert record["batch_id"]
        assert (
            client.get(first_path + "/evidence", params={"batch": record["batch_id"]}).json()[
                "total"
            ]
            == 1
        )
        assert (
            client.get(
                f"/api/intelligence/{evidence.second}/evidence",
                params={
                    "batch": record["batch_id"],
                },
            ).json()["total"]
            == 0
        )
        assert client.get(first_path, headers={"Host": "malicious.example.test"}).status_code == 400
        assert (
            client.get(first_path, headers={"Origin": "https://malicious.example.test"}).status_code
            == 403
        )
        assert client.put("/api/system/health").status_code == 405
    with ReadOnlyDatabase(evidence.path).connect(intelligence=True) as conn:
        for query in ("SELECT fingerprint FROM import_batches", "DELETE FROM port_observations"):
            with pytest.raises(sqlite3.DatabaseError):
                conn.execute(query)
    assert evidence.path.read_bytes() == original
