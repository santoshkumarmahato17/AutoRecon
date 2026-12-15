import json
import sqlite3
from contextlib import closing
from datetime import timedelta

import pytest
from pydantic import ValidationError
from test_dashboard_api import SECRET, SHARED, Evidence
from test_dashboard_api import evidence as evidence

from autorecon.dashboard_api.database import ReadOnlyDatabase
from autorecon.dashboard_api.schemas import utc_text
from autorecon.reporting import intelligence
from autorecon.reporting.intelligence import (
    REPORT_TITLES,
    ReportQuery,
    collect_intelligence_report,
)
from autorecon.storage.database import migrate_database
from autorecon.storage.scope_review import ScopeReview


@pytest.mark.parametrize("report_type", REPORT_TITLES)
def test_advanced_report_binding_redaction_and_stability(evidence: Evidence, report_type: str):
    comparison = evidence.second if report_type == "comparison" else None
    query = ReportQuery(report_type=report_type, comparison=comparison)
    original = evidence.path.read_bytes()
    with ReadOnlyDatabase(evidence.path).connect(intelligence=True) as connection:
        snapshot = collect_intelligence_report(connection, evidence.first, query)
        again = collect_intelligence_report(connection, evidence.first, query)
    assert snapshot == again
    assert snapshot["report"]["report_type"] == report_type
    assert snapshot["report"]["sections"] == list(snapshot["sections"])
    assert snapshot["assessment"]["assessment_id"] == str(evidence.first)
    assert snapshot["assessment"]["scope_revision"] == 1
    assert snapshot["assessment"]["scope_id"] == str(evidence.scope)
    assert snapshot["executive_summary"]["evidence_counts"]["http"] == 3
    assert snapshot["report"]["limitations"]
    assert SECRET not in json.dumps(snapshot)
    if report_type == "comparison":
        assert snapshot["report"]["comparison_scope_revision"] == 2
        assert {item["category"] for item in snapshot["sections"]["comparison"]} == {
            "observations",
            "relationships",
        }
        assert any(item["status"] == "changed" for item in snapshot["sections"]["comparison"])
    else:
        assert "only-second.example.test" not in json.dumps(snapshot)
    assert evidence.path.read_bytes() == original


def test_report_filters_period_before_audit_cap_and_keeps_inventory_paginated(evidence: Evidence):
    older = evidence.now - timedelta(days=100)
    day = older.date().isoformat()
    with closing(sqlite3.connect(evidence.path)) as writer, writer:
        params = (str(evidence.first), str(evidence.scope), 1)
        writer.executemany(
            """INSERT INTO audit_events (occurred_at,kind,reason,allowed,
                   assessment_id,scope_id,revision)
               VALUES (?, 'hostname_import','accepted',1,?,?,?)""",
            [(utc_text(evidence.now), *params)] * 110 + [(utc_text(older), *params)],
        )
    reader = ReadOnlyDatabase(evidence.path)
    with reader.connect(intelligence=True) as connection:
        older_report = collect_intelligence_report(
            connection, evidence.first, ReportQuery(sections="audit", start=day, end=day)
        )
        pages = [
            collect_intelligence_report(
                connection,
                evidence.first,
                ReportQuery(
                    report_type="inventory", page=page, page_size=2, evidence_details=False
                ),
            )
            for page in (1, 2)
        ]
    assert len(older_report["audit"]) == 1
    assert older_report["audit"][0]["timestamp"].startswith(day)
    assert not any(older_report["executive_summary"]["evidence_counts"].values())
    records = [snapshot["sections"]["evidence"] for snapshot in pages]
    assert len(records[0]) == 2 == len(records[1])
    assert {row["id"] for row in records[0]}.isdisjoint(row["id"] for row in records[1])
    for row in records[0] + records[1]:
        assert row["id"] == row["provenance"]["evidence_id"]
        assert row["asset_id"] and row["source"]
        assert "original" not in row and "normalized" not in row


def test_comparison_shares_the_primary_read_snapshot(evidence: Evidence, monkeypatch):
    comparison = intelligence.historical_comparison
    writer = sqlite3.connect(evidence.path, timeout=0)
    updated = False

    def in_flight(connection, assessment_id, query):
        nonlocal updated
        if not updated:
            writer.execute(
                "UPDATE http_observations SET http_status=299 WHERE assessment_id=? AND hostname=?",
                (str(evidence.second), SHARED),
            )
            updated = True
        return comparison(connection, assessment_id, query)

    reader = ReadOnlyDatabase(evidence.path)
    query = ReportQuery(report_type="comparison", comparison=evidence.second)
    try:
        with monkeypatch.context() as patch:
            patch.setattr(intelligence, "historical_comparison", in_flight)
            with reader.connect(intelligence=True) as connection:
                initial = collect_intelligence_report(connection, evidence.first, query)
        writer.commit()
        with reader.connect(intelligence=True) as connection:
            fresh = collect_intelligence_report(connection, evidence.first, query)
    finally:
        writer.close()

    def comparison_status(snapshot: dict) -> set[int]:
        return {
            row["details"]["comparison"]["reported_status"]
            for row in snapshot["sections"]["comparison"]
            if row["category"] == "observations"
            and row["status"] == "changed"
            and row["details"]["comparison"] is not None
        }

    assert updated
    assert comparison_status(initial) == {200}
    assert comparison_status(fresh) == {299}


def test_large_report_keeps_counts_and_real_batch_provenance(evidence: Evidence) -> None:
    migrate_database(evidence.path)
    store = ScopeReview(evidence.path, clock=lambda: evidence.now)
    supplied = {
        "schema_version": 1,
        "assessment_id": str(evidence.first),
        "scope_revision": 1,
        "observed_at": evidence.now.isoformat(),
        "source": "report-fixture",
        "target": SHARED,
        "port": 443,
        "protocol": "tcp",
        "state": "open",
    }
    summary = store.import_port_observations(evidence.first, (json.dumps(supplied),))
    assert summary.accepted == 1
    older = utc_text(evidence.now - timedelta(days=1))
    bulk = [(str(evidence.first), f"bulk-{i}.example.test", older) for i in range(1_001)]
    with closing(sqlite3.connect(evidence.path)) as writer, writer:
        writer.executemany("INSERT INTO hostname_findings VALUES (?,?,?)", bulk)
        writer.executemany(
            """INSERT INTO hostname_observations
               (assessment_id,hostname,source,original_hostname,observed_at)
               VALUES (?,?,'bulk-fixture',?,?)""",
            [(assessment, host, host, timestamp) for assessment, host, timestamp in bulk],
        )
    before = evidence.path.read_bytes()
    with ReadOnlyDatabase(evidence.path).connect(intelligence=True) as connection:
        report = collect_intelligence_report(
            connection,
            evidence.first,
            ReportQuery(sections="evidence,provenance,audit", page_size=100),
        )
    assert len(report["sections"]["evidence"]) == 100
    assert report["report"]["inventory_total"] > 1_000
    assert report["executive_summary"]["asset_inventory_truncated"]
    assert report["executive_summary"]["evidence_counts"]["ports"] == 1
    assert len(report["imports"]) == 1
    assert report["evidence"]["ports"][0]["import_batch_id"] == report["imports"][0]["batch_id"]
    assert any(item["batch_id"] == report["imports"][0]["batch_id"] for item in report["audit"])
    assert evidence.path.read_bytes() == before


@pytest.mark.parametrize(
    "options",
    [
        {"sections": "overview,overview"},
        {"sections": "../../outside"},
        {"report_type": "comparison"},
        {"report_type": "inventory", "sections": "overview"},
        {"start": "2026-01-03", "end": "2026-01-01"},
        {"page_size": 101},
    ],
)
def test_report_query_rejects_invalid_options(options: dict):
    with pytest.raises(ValidationError):
        ReportQuery(**options)
