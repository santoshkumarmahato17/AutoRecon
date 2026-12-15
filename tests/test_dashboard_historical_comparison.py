import json
import sqlite3
from contextlib import closing
from datetime import timedelta
from hashlib import sha256
from uuid import uuid4

from test_dashboard_api import OFFLINE, SECRET, SHARED, Evidence, evidence, make_client

from autorecon.core.scope import DomainRule, ScopeRules
from autorecon.dashboard_api.schemas import utc_text
from autorecon.storage.database import migrate_database
from autorecon.storage.scope_review import ScopeReview

assessment_evidence = evidence


def test_comparison_uses_pinned_rules_and_supporting_record(assessment_evidence: Evidence) -> None:
    case = assessment_evidence
    with closing(sqlite3.connect(case.path)) as conn, conn:
        # Set the latest report on each side to the same status.
        conn.execute(
            "UPDATE http_observations SET http_status = 200 "
            "WHERE assessment_id = ? AND http_status = 503",
            (str(case.first),),
        )
    unchanged = sha256(case.path.read_bytes()).digest()
    path = f"/api/intelligence/{case.first}/comparison"
    params = {"comparison": str(case.second), "page_size": "50"}
    with make_client(case.path) as client:
        response = client.get(path, params=params)
        assert response.status_code == 200, response.text
        assert SECRET not in response.text
        data = response.json()
        assert data["compatibility"] == "equivalent_rules"
        assert data["baseline"]["revision"] == 1
        assert data["comparison"]["revision"] == 2
        assert data["baseline"]["counts"]["http"] == 3
        assert data["comparison"]["counts"]["http"] == 1
        assert data["baseline"]["quality"]["rejected"] == 1
        assert data["baseline"]["first_recorded_at"] <= data["baseline"]["latest_recorded_at"]
        assert {row["source"] for row in data["baseline"]["sources"]} == {
            "inventory",
            "secondary",
            "file",
        }
        assert not data["baseline"]["batch_provenance_available"]
        by_label = {item["label"]: item for item in data["items"]}
        assert by_label[f"http://{OFFLINE}:80"]["status"] == "not_present_in_comparison"
        assert by_label["only-second.example.test"]["status"] == "newly_observed"
        assert by_label[SHARED]["status"] == "present_in_both"
        changed = by_label[f"https://{SHARED}:443"]
        assert changed["status"] == "changed"
        assert changed["baseline"]["status"] == 403
        assert changed["comparison"]["status"] == 200
        edges = client.get(path, params=params | {"category": "relationships"}).json()["items"]
        http_edge = next(
            item
            for item in edges
            if item["kind"] == "url_http" and item["label"].startswith(f"https://{SHARED}")
        )
        assert http_edge["status"] == "changed"
        assert http_edge["baseline"]["status"] == 403
        graph = client.get(path, params=params | {"category": "assets"}).json()["items"]
        assert any(item["kind"] == "domain" and item["status"] == "changed" for item in graph)
        empty = client.get(
            path, params=params | {"start": (case.now.date() + timedelta(days=3)).isoformat()}
        ).json()
        assert empty["total"] == 0 and empty["baseline"]["counts"]["http"] == 0
        assert empty["baseline"]["quality"]["rejected"] == 0
        assert client.post(path, params=params).status_code == 405
        assert client.get(path, params=params | {"comparison": str(uuid4())}).status_code == 404
        assert client.get(path, params=params | {"comparison": str(case.first)}).status_code == 422
        assert client.get(path, params=params | {"page_size": "51"}).status_code == 422
        assert (
            client.get(
                path, params=params | {"start": "2026-04-03", "end": "2026-04-02"}
            ).status_code
            == 422
        )
    assert sha256(case.path.read_bytes()).digest() == unchanged


def test_comparison_caps_inclusive_calendar_dates_over_leap_year(
    assessment_evidence: Evidence,
) -> None:
    case = assessment_evidence
    path = f"/api/intelligence/{case.first}/comparison"
    params = {"comparison": str(case.second), "start": "2024-01-01"}
    with make_client(case.path) as client:
        assert client.get(path, params=params | {"end": "2024-12-31"}).status_code == 200
        response = client.get(path, params=params | {"end": "2025-01-01"})
        assert response.status_code == 422
        assert response.json()["error"]["code"] == "invalid_input"


def test_comparison_exposes_incompatible_scope(assessment_evidence: Evidence) -> None:
    case = assessment_evidence
    store = ScopeReview(case.path, clock=lambda: case.now)
    owner = uuid4()
    scope = store.approve(
        owner,
        ScopeRules(domains=(DomainRule(name="other.test", include_subdomains=True),)),
        acknowledged=True,
        expires_at=case.now + timedelta(days=1),
    )
    third = store.open_assessment(scope.scope_id, owner, revision=1, acknowledged=True)
    store.import_hostnames(third, "other.test", ("www.other.test",), source="fixture")
    with make_client(case.path) as client:
        result = client.get(
            f"/api/intelligence/{case.first}/comparison",
            params={"comparison": str(third), "category": "assets"},
        ).json()
    assert result["compatibility"] == "different_rules"
    assert result["total"] > 0
    assert all(item["status"] == "unable_to_determine" for item in result["items"])


def test_comparison_large_window_is_bounded_and_paginates(assessment_evidence: Evidence) -> None:
    case = assessment_evidence
    observed_at = utc_text(case.now)
    names = [f"large-{number:04}.example.test" for number in range(1_010)]
    with closing(sqlite3.connect(case.path)) as conn, conn:
        conn.executemany(
            "INSERT INTO hostname_findings VALUES (?, ?, ?)",
            [(str(case.first), name, observed_at) for name in names],
        )
        conn.executemany(
            "INSERT INTO hostname_observations VALUES (?, ?, ?, ?, ?)",
            [(str(case.first), name, "large", name, observed_at) for name in names],
        )
    with make_client(case.path) as client:
        path = f"/api/intelligence/{case.first}/comparison"
        params = {"comparison": str(case.second), "page_size": "1"}
        first = client.get(path, params=params).json()
        second = client.get(path, params=params | {"page": "2"}).json()
    assert first["baseline"]["truncated"]
    assert first["baseline"]["evidence_reviewed"] == 1_000
    assert first["baseline"]["evidence_total"] == 1_017
    assert first["baseline"]["counts"]["hostnames"] == 1_014
    assert first["statuses"]["newly_observed"] == 0
    assert first["statuses"]["unable_to_determine"] > 0
    assert sum(first["statuses"].values()) == first["total"] == second["total"]
    assert len(first["items"]) == len(second["items"]) == 1
    assert first["items"][0]["id"] != second["items"][0]["id"]


def test_comparison_utc_filter_and_batch_provenance(assessment_evidence: Evidence) -> None:
    case = assessment_evidence
    migrate_database(case.path)
    store = ScopeReview(case.path, clock=lambda: case.now)
    context = {
        "schema_version": 1,
        "assessment_id": str(case.first),
        "scope_revision": 1,
        "observed_at": case.now.isoformat(),
        "source": "historical",
    }
    assert (
        store.import_port_observations(
            case.first,
            [
                json.dumps(
                    context | {"target": SHARED, "port": 443, "protocol": "tcp", "state": "open"}
                )
            ],
        ).accepted
        == 1
    )
    assert (
        store.import_directory_observations(
            case.first,
            [json.dumps(context | {"target_url": f"https://{SHARED}", "path": f"/token/{SECRET}"})],
        ).accepted
        == 1
    )
    with closing(sqlite3.connect(case.path)) as conn, conn:
        conn.execute(
            "UPDATE port_observations SET observed_at = ? WHERE assessment_id = ?",
            ("2026-06-02T00:30:00+01:00", str(case.first)),
        )
    path = f"/api/intelligence/{case.first}/comparison"
    params = {"comparison": str(case.second)}
    with make_client(case.path) as client:
        response = client.get(path, params=params)
        assert response.status_code == 200, response.text
        assert SECRET not in response.text
        data = response.json()
        assert data["baseline"]["batch_provenance_available"]
        assert data["baseline"]["counts"]["batches"] == 2
        assert {batch["evidence_kind"] for batch in data["baseline"]["recent_batches"]} == {
            "directory",
            "port",
        }
        assert any(
            item["kind"] == "directory" and item["status"] == "unable_to_determine"
            for item in data["items"]
        )
        report = client.get(
            path, params=params | {"start": "2026-06-01", "end": "2026-06-01"}
        ).json()
        assert report["baseline"]["counts"]["ports"] == 1
        assert report["baseline"]["evidence_reviewed"] >= 1
        port = next(item for item in report["items"] if item["kind"] == "port")
        assert port["baseline"]["timestamp"] == "2026-06-01T23:30:00.000000+00:00"
        assert port["baseline"]["batch_id"] is not None
