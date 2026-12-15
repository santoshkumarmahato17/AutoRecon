"""Exercise read-only analytics with synthetic stored observations and decisions."""

import json
import sqlite3
from contextlib import closing
from datetime import timedelta
from uuid import uuid4

from test_dashboard_api import FRONTEND, SECRET, SHARED, Evidence, make_client
from test_dashboard_api import evidence as evidence

from autorecon.dashboard_api.analytics import AnalyticsQuery, analytics_report
from autorecon.dashboard_api.database import ReadOnlyDatabase
from autorecon.dashboard_api.schemas import utc_text
from autorecon.storage.database import migrate_database
from autorecon.storage.scope_review import ScopeReview


def _url(evidence: Evidence) -> str:
    return f"/api/intelligence/{evidence.first}/analytics"


def test_analytics_scoped_counts_and_pagination(evidence: Evidence) -> None:
    store = ScopeReview(evidence.path, clock=lambda: evidence.now)
    store.import_hostnames(
        evidence.second, "example.test", ("private-second.example.test",), source="second-only"
    )
    before = evidence.path.read_bytes()
    with make_client(evidence.path, FRONTEND) as client:
        response = client.get(_url(evidence), params={"page_size": 2})
        assert response.status_code == 200, response.text
        result = response.json()
        assert result["revision"] == 1
        assert result["counts"]["hostnames"] == 3
        assert result["http_status"] == {
            "2xx": 0,
            "3xx": 0,
            "4xx": 1,
            "5xx": 1,
            "unknown": 1,
            "other": 0,
        }
        assert result["assessments"]["total"] == result["assessments"]["unknown"] == 2
        assert not result["limits"]["batch_history_available"]
        assert set(result["distribution"]["assessments"]) == {
            str(evidence.first),
            str(evidence.second),
        }
        assert "second-only" not in response.text and SECRET not in response.text
        assert sum(result["distribution"]["sources"].values()) == result["freshness"]["total"]
        assert sum(result["freshness"]["counts"].values()) == result["freshness"]["total"]
        page1 = {row["id"] for row in result["freshness"]["items"]}
        next_page = client.get(_url(evidence), params={"page_size": 2, "page": 2}).json()
        assert len(page1) == len(next_page["freshness"]["items"]) == 2
        assert page1.isdisjoint(row["id"] for row in next_page["freshness"]["items"])
        assert client.get(_url(evidence), params={"recent_days": 100}).status_code == 422
        assert (
            client.get(
                _url(evidence), params={"start": "2025-01-01", "end": "2026-01-03"}
            ).status_code
            == 422
        )
        assert client.get(_url(evidence), params={"start": "2025-1-1"}).status_code == 422
        assert client.get(_url(evidence), params={"page_size": 101}).status_code == 422
        assert (
            client.get(_url(evidence).replace(str(evidence.first), str(uuid4()))).status_code == 404
        )
        assert client.post(_url(evidence)).status_code == 405
        assert (
            client.get(
                _url(evidence), headers={"Origin": "https://foreign.example.test"}
            ).status_code
            == 403
        )
    assert evidence.path.read_bytes() == before


def test_analytics_utc_ranges_freshness_thresholds_and_unusable_timestamps(
    evidence: Evidence,
) -> None:
    with closing(sqlite3.connect(evidence.path)) as writer, writer:
        writer.execute(
            "UPDATE http_observations SET observed_at='2025-05-01T00:30:00+02:00' "
            "WHERE assessment_id=? AND http_status=403",
            (str(evidence.first),),
        )
        writer.execute(
            "UPDATE http_observations SET observed_at='2025-02-30T15:30:00+00:00' "
            "WHERE assessment_id=? AND http_status=503",
            (str(evidence.first),),
        )
        writer.execute(
            "UPDATE http_observations SET observed_at='2025-04-30T23:59:59.999999+00:00' "
            "WHERE assessment_id=? AND http_status IS NULL",
            (str(evidence.first),),
        )
        writer.execute(
            "UPDATE hostname_observations SET observed_at='2099-01-01T00:00:00+00:00' "
            "WHERE assessment_id=? AND source='secondary'",
            (str(evidence.first),),
        )
    with make_client(evidence.path) as client:
        filtered = client.get(_url(evidence), params={"start": "2025-04-30", "end": "2025-04-30"})
        assert filtered.status_code == 200, filtered.text
        result = filtered.json()
        assert result["counts"]["http"] == result["freshness"]["total"] == 2
        assert result["freshness"]["counts"]["stale"] == 2
        assert all(
            row["recorded_at"].startswith("2025-04-30") for row in result["freshness"]["items"]
        )
        assert [row["date"] for row in result["trends"]] == ["2025-04-30"]
        assert result["trends"][0]["evidence"] == 2
        full = client.get(_url(evidence)).json()
        assert full["freshness"]["counts"]["unknown"] == 2
        assert max(row["date"] for row in full["trends"]) == evidence.now.date().isoformat()
        assert any(issue["rule"] == "unusual_timestamps" for issue in full["issues"])
    now = evidence.now + timedelta(days=14)
    with ReadOnlyDatabase(evidence.path).connect(intelligence=True) as conn:
        first = analytics_report(
            conn, evidence.first, AnalyticsQuery(recent_days=10, stale_days=20), now=now
        )
        second = analytics_report(
            conn, evidence.first, AnalyticsQuery(recent_days=10, stale_days=20), now=now
        )
    assert first == second
    assert first.freshness.counts["aging"] > 0
    assert first.freshness.counts["stale"] == 2
    assert any(insight.rule == "stale_evidence" and insight.records for insight in first.insights)


def test_analytics_tracks_decisions_and_conflicting_projected_values(evidence: Evidence) -> None:
    migrate_database(evidence.path)
    store = ScopeReview(evidence.path, clock=lambda: evidence.now)
    metadata = {
        "schema_version": 1,
        "assessment_id": str(evidence.first),
        "scope_revision": 1,
        "observed_at": evidence.now.isoformat(),
        "source": "synthetic-check",
        "target": SHARED,
        "port": 443,
        "protocol": "tcp",
    }
    known = json.dumps(metadata | {"state": "open"})
    summary = store.import_port_observations(
        evidence.first,
        (
            known,
            json.dumps(metadata | {"state": "unknown"}),
            json.dumps(metadata | {"state": "closed"}),
            known,
            "{}",
        ),
    )
    assert (summary.accepted, summary.duplicates, summary.rejected) == (3, 1, 1)
    with closing(sqlite3.connect(evidence.path)) as writer, writer:
        writer.execute(
            "UPDATE import_batches SET summary='{}' WHERE assessment_id=? AND evidence_kind='port'",
            (str(evidence.first),),
        )
    before = evidence.path.read_bytes()
    with make_client(evidence.path) as client:
        response = client.get(_url(evidence))
        assert response.status_code == 200, response.text
        result = response.json()
        assert result["limits"]["batch_history_available"]
        assert result["counts"]["batches"] == 1
        assert result["port_states"]["open"] == result["port_states"]["unknown"] == 1
        issues = {issue["rule"]: issue for issue in result["issues"]}
        assert issues["duplicate_decisions"]["records"][0].startswith("audit:")
        assert issues["missing_fields"]["records"][0].startswith("audit:")
        assert issues["incomplete_batches"]["records"][0].startswith("batch:")
        assert issues["batch_validation_failures"]["metric"] == 1
        assert (
            issues["batch_validation_failures"]["records"]
            == issues["incomplete_batches"]["records"]
        )
        conflict = issues["conflicting_values"]
        assert conflict["metric"] == len(conflict["records"]) == 2
        assert conflict["sources"] == ["synthetic-check"]
        assert any(point["imports"] == 1 and point["duplicates"] >= 1 for point in result["trends"])
        assert (
            sum(point["duplicates"] for point in result["trends"]) == result["counts"]["duplicates"]
        )
    assert evidence.path.read_bytes() == before


def test_analytics_preserves_exact_aggregate_above_asset_cap(evidence: Evidence) -> None:
    older = evidence.now - timedelta(days=120)
    older_day = older.date().isoformat()
    context = [
        (str(evidence.first), f"asset-{index}.example.test", utc_text(evidence.now))
        for index in range(1200)
    ]
    with closing(sqlite3.connect(evidence.path)) as writer, writer:
        writer.executemany("INSERT INTO hostname_findings VALUES (?,?,?)", context)
        writer.executemany(
            "INSERT INTO hostname_observations VALUES (?,?,'load-test',?,?)",
            [(assessment, host, host, timestamp) for assessment, host, timestamp in context],
        )
        writer.execute(
            "INSERT INTO hostname_observations VALUES (?,?,'older-source',?,?)",
            (str(evidence.first), SHARED, SHARED, utc_text(older)),
        )
    with make_client(evidence.path) as client:
        response = client.get(_url(evidence), params={"page_size": 100})
        assert response.status_code == 200, response.text
        report = response.json()
        assert len(report["freshness"]["items"]) == 100
        assert report["counts"]["hostnames"] == 1203
        assert report["distribution"]["sources"]["load-test"] == 1200
        assert report["counts"]["assets"] < 1203
        assert report["limits"]["asset_window"] == 1000
        assert report["limits"]["asset_truncated"] and report["limits"]["quality_truncated"]
        dates = {"start": older_day, "end": older_day}
        older_report = client.get(_url(evidence), params=dates).json()
        stale = next(item for item in older_report["insights"] if item["rule"] == "stale_evidence")
        reference = stale["evidence"][0]
        assert stale["records"] == [reference["id"]]
        assert reference["hostname"] == SHARED and reference["source"] == "older-source"
        url = f"/api/intelligence/{evidence.first}/evidence"
        assert client.get(url, params={"record": reference["id"]}).json()["total"] == 0
        resolved = client.get(
            url,
            params={
                "record": reference["id"],
                "q": reference["hostname"],
                "source": reference["source"],
            },
        ).json()
        assert resolved["items"][0]["id"] == reference["id"]
