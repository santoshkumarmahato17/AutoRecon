import json
import subprocess
from hashlib import sha256
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_dashboard_api import BASE, SHARED, Evidence, evidence
from typer.testing import CliRunner

from autorecon.cli import app
from autorecon.core.exceptions import ConfigurationError, ScopeViolationError
from autorecon.dashboard_api.config import HOST, DashboardConfig
from autorecon.dashboard_api.main import create_app
from autorecon.integrations.supplied_tools import normalize_capture
from autorecon.storage.scope_review import ScopeReview

tool_evidence = evidence


def nmap_output(address: str = "192.0.2.10", version: str = "7.95") -> str:
    return (
        f'<!DOCTYPE nmaprun><nmaprun scanner="nmap" version="{version}">'
        f'<host><address addr="{address}" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="443"><state state="open"/></port>'
        '<port protocol="tcp" portid="443"><state state="open"/></port>'
        "</ports></host></nmaprun>"
    )


def test_nmap_normalizes_bound_tcp_evidence_without_mutating_database(
    tool_evidence: Evidence,
    tmp_path: Path,
) -> None:
    case = tool_evidence
    path = tmp_path / "nmap.xml"
    path.write_text(nmap_output(), encoding="utf8")
    before = sha256(case.path.read_bytes()).digest()
    result = normalize_capture(
        "nmap", path, ScopeReview(case.path, read_only=True), case.first, case.now
    )
    assert result.version == "7.95" and len(result.records) == 1
    record = json.loads(result.records[0])
    assert record["scope_revision"] == 1 and record["assessment_id"] == str(case.first)
    assert record["target"] == "192.0.2.10" and record["port"] == 443
    assert result.digest == sha256(path.read_bytes()).hexdigest()
    assert record["evidence_ref"].startswith("sha256-")
    assert sha256(case.path.read_bytes()).digest() == before
    imported = ScopeReview(case.path, initialize=False).import_port_observations(
        case.first, result.records
    )
    assert imported.accepted == 1


def test_unsupported_and_out_of_scope_nmap_files(tool_evidence: Evidence, tmp_path: Path) -> None:
    case = tool_evidence
    path = tmp_path / "nmap.xml"
    for data, error in (
        (nmap_output("198.51.100.8"), ScopeViolationError),
        (nmap_output(version="unknown"), ConfigurationError),
        ("<nmaprun>", ConfigurationError),
        ("x" * (1024 * 1024 + 1), ConfigurationError),
    ):
        path.write_text(data, encoding="utf8")
        with pytest.raises(error):
            normalize_capture(
                "nmap", path, ScopeReview(case.path, read_only=True), case.first, case.now
            )


def test_subfinder_and_httpx_preserve_validation_and_deduplicate(
    tool_evidence: Evidence,
    tmp_path: Path,
) -> None:
    case = tool_evidence
    store = ScopeReview(case.path, read_only=True)
    path = tmp_path / "provided.jsonl"
    path.write_text(f'{SHARED.upper()}\n{{"host":"{SHARED}"}}\n', encoding="utf8")
    result = normalize_capture(
        "subfinder", path, store, case.first, case.now, parent="example.test"
    )
    assert result.records == (SHARED,)
    path.write_text("other.test\n", encoding="utf8")
    with pytest.raises(ScopeViolationError):
        normalize_capture("subfinder", path, store, case.first, case.now, parent="example.test")

    details = {
        "url": f"https://{SHARED}",
        "status_code": 200,
        "dns_answers": ["192.0.2.10"],
        "expected_ip": "192.0.2.10",
        "observed_peer": "192.0.2.10",
    }
    path.write_text(json.dumps(details) + "\n", encoding="utf8")
    result = normalize_capture("httpx", path, store, case.first, case.now, parent="example.test")
    assert json.loads(result.records[0])["outcome"] == "reachable"
    path.write_text(
        json.dumps(details | {"final_url": "https://other.test"}) + "\n", encoding="utf8"
    )
    with pytest.raises(ConfigurationError):
        normalize_capture("httpx", path, store, case.first, case.now, parent="example.test")
    path.write_text(
        json.dumps({key: value for key, value in details.items() if key != "observed_peer"}),
        encoding="utf8",
    )
    with pytest.raises(ConfigurationError):
        normalize_capture("httpx", path, store, case.first, case.now, parent="example.test")


def test_cli_dry_run_and_dashboard_read_without_process_execution(
    tool_evidence: Evidence,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case = tool_evidence
    path = tmp_path / "nmap.xml"
    path.write_text(nmap_output(), encoding="utf8")
    journal = tmp_path / "events.sqlite3"
    monkeypatch.setenv("AUTORECON_EVENT_DB", str(journal))

    def forbid(*args, **kwargs):
        raise AssertionError("Process execution is outside this workflow.")

    monkeypatch.setattr(subprocess, "Popen", forbid)
    args = [
        "tool-evidence",
        "normalize",
        "nmap",
        "--scope-db",
        str(case.path),
        "--input",
        str(path),
        "--assessment-id",
        str(case.first),
        "--observed-at",
        case.now.isoformat(),
        "--dry-run",
    ]
    cli = CliRunner()
    assert cli.invoke(app, args).exit_code == 2
    result = cli.invoke(app, [*args, "--authorized"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["records"] == 1
    assert not journal.exists()
    with TestClient(
        create_app(DashboardConfig(case.path)), base_url=BASE, client=(HOST, 50_000)
    ) as client:
        response = client.get("/api/tool-integrations")
        assert response.status_code == 200
        assert {row["id"] for row in response.json()} == {"nmap", "subfinder", "httpx"}
        assert all(isinstance(row["candidate_found"], bool) for row in response.json())
        assert client.post("/api/tool-integrations", json={}).status_code == 405
