import csv
import io
import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock
from uuid import uuid4

import pytest
from pypdf import PdfReader
from typer.testing import CliRunner

from autorecon.cli import app
from autorecon.core.exceptions import AuthorizationError, StorageError
from autorecon.core.scope import DomainRule, ScopeRules
from autorecon.reporting import export, snapshot
from autorecon.reporting.export import ExportFormat, canonical_bytes, verify_report, write_report
from autorecon.reporting.render import render_csv, render_html, render_pdf
from autorecon.reporting.snapshot import collect_report
from autorecon.storage.assessment_history import AssessmentHistory, AssessmentState
from autorecon.storage.database import migrate_database
from autorecon.storage.scope_review import ScopeReview

HOST = "app.example.test"
ORIGIN = f"https://{HOST}"
NOW = datetime.now(UTC)


@pytest.fixture
def evidence(tmp_path: Path):
    path = tmp_path / "report.sqlite3"
    migrate_database(path)
    store = ScopeReview(path, initialize=False, clock=lambda: NOW)
    operator = uuid4()
    rules = ScopeRules(
        domains=(DomainRule(name="example.test", include_subdomains=True),),
        networks=("192.0.2.0/24",),
        web_origins=(ORIGIN,),
    )
    revision = store.approve(operator, rules, acknowledged=True, expires_at=NOW + timedelta(days=1))
    first = store.open_assessment(revision.scope_id, operator, revision=1, acknowledged=True)
    other = store.open_assessment(revision.scope_id, operator, revision=1, acknowledged=True)
    store.import_hostnames(first, "example.test", [HOST], source="inventory")
    store.import_hostnames(other, "example.test", ["isolated.example.test"], source="private")
    store.import_http_observations(
        first,
        "example.test",
        [
            json.dumps(
                {
                    "hostname": HOST,
                    "scheme": "https",
                    "outcome": "reachable",
                    "http_status": 403,
                    "observed_at": NOW.isoformat(),
                    "dns_answers": ["192.0.2.5"],
                    "expected_ip": "192.0.2.5",
                    "observed_peer": "192.0.2.5",
                    "metadata": {
                        "title": "private-secret",
                        "server": "private-server",
                        "response_time_ms": 124,
                        "tls_valid": True,
                    },
                }
            )
        ],
        source="inventory",
    )
    supplied = {
        "schema_version": 1,
        "assessment_id": str(first),
        "scope_revision": 1,
        "observed_at": NOW.isoformat(),
        "source": "inventory",
    }
    store.import_port_observations(
        first,
        [
            json.dumps(
                supplied
                | {
                    "target": HOST,
                    "port": 443,
                    "protocol": "tcp",
                    "state": "open",
                }
            )
        ],
    )
    store.import_directory_observations(
        first,
        [
            json.dumps(
                supplied
                | {
                    "target_url": ORIGIN,
                    "path": "/docs",
                    "reported_status_code": 404,
                }
            ),
            json.dumps(
                supplied
                | {
                    "target_url": ORIGIN,
                    "path": "/token/private-secret",
                    "reported_status_code": 200,
                }
            ),
        ],
    )
    AssessmentHistory(path, clock=lambda: NOW).transition(
        first, operator, AssessmentState.COMPLETED, acknowledged=True
    )
    return path, operator, first, other


def test_report_snapshot_is_scoped_deterministic_and_read_only(evidence) -> None:
    path, operator, first, other = evidence
    original = path.read_bytes()
    report = collect_report(path, first, operator, acknowledged=True)
    assert report["assessment"]["state"] == "completed"
    assert report["assessment"]["scope_revision"] == 1
    assert report["assessment"]["created_at"] and report["assessment"]["completed_at"]
    assert report["executive_summary"]["evidence_counts"] == {
        "hostnames": 1,
        "http": 1,
        "ports": 1,
        "directories": 2,
    }
    assert report["executive_summary"]["vulnerability_severity"] == "Unclassified"
    assert report["evidence"]["http"][0]["response_time_ms"] == 124
    assert report["evidence"]["directories"][1]["normalized_path"] == "[redacted]"
    assert report["evidence"]["ports"][0]["state"] == "open"
    assert len(report["imports"]) == 4
    assert all(records[0]["import_batch_id"] for records in report["evidence"].values())
    assert all(
        item not in canonical_bytes(report)
        for item in (
            b"isolated.example.test",
            b"private-secret",
            b"private-server",
            str(other).encode(),
        )
    )
    assert report == collect_report(path, first, operator, acknowledged=True)
    assert path.read_bytes() == original
    with pytest.raises(AuthorizationError):
        collect_report(path, first, uuid4(), acknowledged=True)
    with pytest.raises(AuthorizationError):
        collect_report(path, first, operator, acknowledged=False)
    with pytest.raises(AuthorizationError):
        collect_report(path, uuid4(), operator, acknowledged=True)
    empty = collect_report(path, other, operator, acknowledged=True)
    assert empty["executive_summary"]["absent_categories"] == ["http", "ports", "directories"]


def test_all_artifacts_integrity_preservation_and_offline(evidence, tmp_path, monkeypatch) -> None:
    path, operator, first, _ = evidence
    guarded = Mock(side_effect=AssertionError("report attempted external activity"))
    for name in (
        "socket.getaddrinfo",
        "socket.create_connection",
        "socket.socket.connect",
        "subprocess.Popen",
        "os.system",
    ):
        monkeypatch.setattr(name, guarded)
    report = collect_report(path, first, operator, acknowledged=True)
    folder = write_report(report, tmp_path, ExportFormat.ALL)
    other = write_report(report, tmp_path, ExportFormat.JSON)
    assert folder != other
    assert verify_report(folder) == verify_report(other)
    payload = json.loads((folder / "report.json").read_bytes())
    assert payload["snapshot"] == report
    assert set(payload["metadata"]["import_batch_ids"]) == {
        batch["batch_id"] for batch in report["imports"]
    }
    assert (folder / "report.html").read_text(encoding="utf-8").count("<script") == 0
    pdf = PdfReader(folder / "report.pdf")
    assert len(pdf.pages) >= 2
    assert "Security Assessment Report" in pdf.pages[0].extract_text()
    assert "Methodology and limitations" in "".join(page.extract_text() for page in pdf.pages)
    csv_ports = list(csv.DictReader(io.StringIO((folder / "ports.csv").read_text("utf-8-sig"))))
    assert csv_ports[0]["assessment_id"] == str(first)
    assert csv_ports[0]["port"] == "443"
    (folder / "report.html").write_text("changed", encoding="utf-8")
    with pytest.raises(StorageError, match="verification failed"):
        verify_report(folder)
    assert verify_report(other) == payload["metadata"]["snapshot_sha256"]
    guarded.assert_not_called()


def test_rendering_escapes_html_csv_formulas_and_handles_long_unicode(evidence) -> None:
    path, operator, first, _ = evidence
    report = collect_report(path, first, operator, acknowledged=True)
    formula = "\u200e \t＝1+1"
    markup = '<img src="https://example.test/secret" onerror="alert(1)">'
    report["evidence"]["hostnames"][0]["hostname"] = formula
    report["evidence"]["hostnames"][0]["original_hostname"] = markup + " café 漢 " + "x" * 1000
    metadata = {
        "generated_at": NOW.isoformat(),
        "software_version": "0.1.0",
        "classification": None,
        "snapshot_sha256": "0" * 64,
    }
    html = render_html(report, metadata).decode()
    assert markup not in html and "&lt;img" in html and "café 漢" in html
    assert "default-src 'none'" in html
    hostname_csv = render_csv(report)["hostnames.csv"].decode("utf-8-sig")
    row = next(csv.DictReader(io.StringIO(hostname_csv)))
    assert row["hostname"] == "'" + formula
    pdf = PdfReader(io.BytesIO(render_pdf(report, metadata)))
    text = "".join(page.extract_text() for page in pdf.pages)
    assert "café" in text and "[U+6F22]" in text
    assert all(not page.get("/Annots") for page in pdf.pages)


def test_snapshot_reader_blocks_concurrent_commit(evidence, monkeypatch) -> None:
    path, operator, first, _ = evidence
    original = snapshot._evidence
    tested = False

    def with_writer(*args, **kwargs):
        nonlocal tested
        with closing(sqlite3.connect(path, timeout=0)) as writer:
            writer.execute("UPDATE http_observations SET http_status = 200")
            with pytest.raises(sqlite3.OperationalError, match="locked"):
                writer.commit()
        tested = True
        return original(*args, **kwargs)

    monkeypatch.setattr(snapshot, "_evidence", with_writer)
    report = collect_report(path, first, operator, acknowledged=True)
    assert tested
    assert report["evidence"]["http"][0]["http_status"] == 403


def test_report_projects_unexpected_database_values_without_leaking(evidence) -> None:
    path, operator, first, _ = evidence
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute(
            "UPDATE directory_observations SET original_url = ? WHERE original_path = '/docs'",
            ("https://user:credential-leak@app.example.test/docs",),
        )
        connection.execute(
            "UPDATE http_observations SET final_origin = ?, metadata = ?",
            (
                f"{ORIGIN}/private?token=query-leak",
                json.dumps({"content_type": "text/plain; secret=metadata-leak"}),
            ),
        )
        connection.execute(
            "UPDATE audit_events SET reason = ? WHERE kind = 'directory_import'",
            ("audit-leak",),
        )
    report = collect_report(path, first, operator, acknowledged=True)
    assert report["evidence"]["directories"][0]["original_url"] is None
    assert report["evidence"]["http"][0]["final_origin"] is None
    assert report["evidence"]["http"][0]["content_type"] is None
    assert all(
        secret not in canonical_bytes(report)
        for secret in (b"credential-leak", b"query-leak", b"metadata-leak", b"audit-leak")
    )


def test_cli_and_failed_pdf_leave_previous_reports_intact(evidence, tmp_path, monkeypatch) -> None:
    path, operator, first, _ = evidence
    runner = CliRunner()
    select = [
        "--scope-db",
        str(path),
        "--assessment-id",
        str(first),
        "--operator-id",
        str(operator),
        "--authorized",
    ]
    preview = runner.invoke(app, ["report", "preview", *select])
    assert preview.exit_code == 0 and "Unclassified" in preview.output
    invalid = runner.invoke(app, ["report", "preview", *select, "--assessment-id", "../x"])
    assert invalid.exit_code == 2
    result = runner.invoke(
        app, ["report", "generate", *select, "--output-dir", str(tmp_path), "--format", "json"]
    )
    assert result.exit_code == 0, result.output
    (existing,) = tmp_path.glob("autorecon-report-*")
    verified = runner.invoke(app, ["report", "verify", "--report-dir", str(existing)])
    assert verified.exit_code == 0 and "verified" in verified.output
    monkeypatch.setattr(export, "render_pdf", Mock(side_effect=StorageError("PDF failed.")))
    failed = runner.invoke(app, ["report", "generate", *select, "--output-dir", str(tmp_path)])
    assert failed.exit_code == 1
    assert list(tmp_path.glob("autorecon-report-*")) == [existing]
    manifest_path = existing / "manifest.json"
    manifest = json.loads(manifest_path.read_bytes())
    manifest["artifact_sha256"]["../report.json"] = manifest["artifact_sha256"].pop("report.json")
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(StorageError, match="verification failed"):
        verify_report(existing)
