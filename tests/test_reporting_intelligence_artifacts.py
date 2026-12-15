"""Exercise advanced artifacts through the existing local verifier."""

import csv
import json
from base64 import b64decode
from copy import deepcopy
from hashlib import sha256
from io import BytesIO, StringIO
from pathlib import Path

import pytest
from pypdf import PdfReader
from test_dashboard_api import Evidence
from test_dashboard_api import evidence as evidence

from autorecon.core.exceptions import ConfigurationError, StorageError
from autorecon.dashboard_api.database import ReadOnlyDatabase
from autorecon.reporting import export
from autorecon.reporting.export import (
    ExportFormat,
    build_intelligence_artifact,
    canonical_bytes,
    intelligence_metadata,
    verify_report,
)
from autorecon.reporting.intelligence import ReportQuery, collect_intelligence_report
from autorecon.reporting.render import REPORT_TITLES
from autorecon.reporting.snapshot import REPORT_VERSION
from autorecon.storage.database import migrate_database

_ASSESSMENT = "10101010-0000-4000-8000-000000000001"
_SECOND = "10101010-0000-4000-8000-000000000002"
_SCOPE = "20202020-0000-4000-8000-000000000001"
_OTHER_SCOPE = "20202020-0000-4000-8000-000000000002"
_BATCH = "30303030-0000-4000-8000-000000000001"
_MARKUP = "<script>alert('unsafe')</script>"
_FORMULA = "\u200f=1+1"
_UNICODE = "Réseau 日本"
_LIMIT = "Scope changes limit historical interpretation."


def snapshot(report_type: str = "executive", *, charts: bool = True) -> dict:
    return {
        "report_schema_version": REPORT_VERSION,
        "assessment": {
            "assessment_id": _ASSESSMENT,
            "scope_id": _SCOPE,
            "scope_revision": 2,
            "state": "completed",
        },
        "authorized_scope": {"domains": ["example.test"]},
        "executive_summary": {"evidence_counts": {"hostnames": 1, "http": 0, "ports": 0}},
        "report": {
            "report_type": report_type,
            "charts": charts,
            "start": "2026-03-01",
            "end": "2026-03-31",
            "comparison": _SECOND if report_type == "comparison" else None,
            "comparison_scope_id": _OTHER_SCOPE if report_type == "comparison" else None,
            "comparison_scope_revision": 3 if report_type == "comparison" else None,
            "data_sources": ["synthetic"],
            "limitations": [_LIMIT],
        },
        "evidence": {},
        "imports": [{"batch_id": _BATCH}],
        "audit": [],
        "sections": {
            "insights": [
                {"source": _MARKUP, "observation": _UNICODE},
                {"source": _FORMULA, "record_id": "hostname:fixture"},
            ],
            "relationships": [],
        },
        "methodology": ["Review the retained evidence and its source."],
    }


@pytest.mark.parametrize("report_type", REPORT_TITLES)
@pytest.mark.parametrize(
    "format_", tuple(item for item in ExportFormat if item != ExportFormat.ALL)
)
def test_advanced_artifact_types_and_local_verification(
    tmp_path: Path, report_type: str, format_: ExportFormat
) -> None:
    data = snapshot(report_type)
    original = deepcopy(data)
    artifact = build_intelligence_artifact(data, format_)
    filename = artifact["filename"]
    content = b64decode(artifact["content_base64"], validate=True)
    metadata = artifact["metadata"]
    hashes = artifact["artifact_sha256"]
    assert metadata["report_id"] == intelligence_metadata(data)["report_id"]
    assert metadata["report_type"] == report_type
    assert metadata["report_parameters"] == data["report"]
    assert metadata["assessment_id"] == _ASSESSMENT
    assert metadata["assessment_status"] == "completed"
    assert metadata["scope_id"] == _SCOPE and metadata["scope_revision"] == 2
    if report_type == "comparison":
        assert metadata["comparison_assessment_id"] == _SECOND
        assert metadata["comparison_scope_revision"] == 3
    assert metadata["snapshot_sha256"] == sha256(canonical_bytes(data)).hexdigest()
    assert metadata["import_batch_ids"] == [_BATCH]
    assert data == original
    assert hashes == {filename: sha256(content).hexdigest()}
    assert filename == f"report.{format_.value}"

    (tmp_path / filename).write_bytes(content)
    (tmp_path / "manifest.json").write_text(
        json.dumps({"metadata": metadata, "artifact_sha256": hashes}), encoding="utf-8"
    )
    assert verify_report(tmp_path) == metadata["snapshot_sha256"]

    if format_ == ExportFormat.JSON:
        assert json.loads(content) == {"metadata": metadata, "snapshot": data}
    elif format_ == ExportFormat.CSV:
        rows = list(csv.DictReader(StringIO(content.decode("utf-8-sig"))))
        assert any(row["field"] == "source" and row["value"] == "'" + _FORMULA for row in rows)
        assert any(row["value"] == _UNICODE for row in rows)
        assert any(row["field"] == "scope_id" and row["value"] == _SCOPE for row in rows)
        assert any(row["field"] == "limitation" and row["value"] == _LIMIT for row in rows)
    elif format_ == ExportFormat.HTML:
        html = content.decode("utf-8")
        assert REPORT_TITLES[report_type] in html
        assert metadata["report_id"] in html
        assert "Recorded evidence distribution" in html and "<meter" in html
        assert _MARKUP not in html and "&lt;script&gt;" in html and _UNICODE in html
        assert "No records available." in html
        assert _LIMIT in html
        if report_type == "comparison":
            assert _SECOND in html and _OTHER_SCOPE in html
    else:
        pages = PdfReader(BytesIO(content)).pages
        pdf = "\n".join(page.extract_text() for page in pages)
        assert REPORT_TITLES[report_type] in pdf
        assert metadata["report_id"] in pdf
        assert "Recorded evidence distribution" in pdf
        assert "Page 1" in pdf and "U+65E5" in pdf
        assert _LIMIT in pdf
        if report_type == "comparison":
            assert _SECOND in pdf and _OTHER_SCOPE in pdf


def test_advanced_verifier_rejects_tampering_even_if_artifact_hash_changes(tmp_path: Path) -> None:
    artifact = build_intelligence_artifact(snapshot(), ExportFormat.JSON)
    data = json.loads(b64decode(artifact["content_base64"]))
    report = tmp_path / artifact["filename"]
    manifest = tmp_path / "manifest.json"
    assurance = {key: artifact[key] for key in ("metadata", "artifact_sha256")}
    data["snapshot"]["assessment"]["scope_revision"] = 99
    altered = json.dumps(data).encode()
    report.write_bytes(altered)
    manifest.write_text(json.dumps(assurance), encoding="utf-8")
    with pytest.raises(StorageError, match="Report verification failed"):
        verify_report(tmp_path)
    assurance["artifact_sha256"][report.name] = sha256(altered).hexdigest()
    manifest.write_text(json.dumps(assurance), encoding="utf-8")
    with pytest.raises(StorageError, match="Report verification failed"):
        verify_report(tmp_path)
    assurance["artifact_sha256"] = {"../report.json": sha256(altered).hexdigest()}
    manifest.write_text(json.dumps(assurance), encoding="utf-8")
    with pytest.raises(StorageError, match="Report verification failed"):
        verify_report(tmp_path)


def test_advanced_artifact_sizes_and_chart_selection(monkeypatch: pytest.MonkeyPatch) -> None:
    artifact = build_intelligence_artifact(snapshot(charts=False), ExportFormat.HTML)
    assert b"<meter " not in b64decode(artifact["content_base64"])
    with pytest.raises(ConfigurationError, match="Choose JSON, CSV, HTML, or PDF"):
        build_intelligence_artifact(snapshot(), ExportFormat.ALL)
    monkeypatch.setattr(export, "_MAX_INTELLIGENCE_ARTIFACT", 10)
    with pytest.raises(StorageError, match="rendered report exceeds"):
        build_intelligence_artifact(snapshot(), ExportFormat.JSON)
    monkeypatch.setattr(export, "_MAX_INTELLIGENCE_SNAPSHOT", 10)
    with pytest.raises(StorageError, match="report snapshot exceeds"):
        intelligence_metadata(snapshot())


def test_comparison_pdf_renders_actual_projected_rows(evidence: Evidence) -> None:
    fixture = evidence
    migrate_database(fixture.path)
    before = fixture.path.read_bytes()
    with ReadOnlyDatabase(fixture.path).connect(intelligence=True) as connection:
        projected = collect_intelligence_report(
            connection,
            fixture.first,
            ReportQuery(report_type="comparison", comparison=fixture.second),
        )
    report = build_intelligence_artifact(projected, ExportFormat.PDF)
    pages = PdfReader(BytesIO(b64decode(report["content_base64"]))).pages
    text = " ".join(" ".join(page.extract_text() for page in pages).split())
    assert str(fixture.first) in text and str(fixture.second) in text
    assert f"Comparison scope revision {projected['report']['comparison_scope_revision']}" in text
    assert "status: changed" in text
    assert "Current reachability, availability, and removals require independent evidence." in text
    assert fixture.path.read_bytes() == before
