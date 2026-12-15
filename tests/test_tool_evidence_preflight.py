import json
import socket
import sqlite3
import subprocess
from contextlib import closing
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from unittest.mock import Mock
from uuid import uuid4

import pytest
from test_dashboard_api import NONE, OFFLINE, SHARED, Evidence, evidence
from typer.testing import CliRunner

from autorecon.cli import app
from autorecon.core.exceptions import AuthorizationError, ConfigurationError, ScopeViolationError
from autorecon.integrations.supplied_tools import preflight_capture_targets
from autorecon.storage.scope_review import ScopeReview

preflight_evidence = evidence


def test_cli_preflight_reads_pinned_scope_without_processes_network_or_writes(
    preflight_evidence: Evidence, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = preflight_evidence
    journal = tmp_path / "journal.sqlite3"
    monkeypatch.setenv("AUTORECON_EVENT_DB", str(journal))
    forbidden = Mock(side_effect=AssertionError("Only local database reads are permitted."))
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    before = case.path.read_bytes()
    args = [
        "tool-evidence",
        "preflight",
        "httpx",
        "--scope-db",
        str(case.path),
        "--assessment-id",
        str(case.first),
        "--expected-revision",
        "1",
        "--target",
        SHARED.upper() + ".",
        "--target",
        SHARED,
    ]
    cli = CliRunner()
    rejected = cli.invoke(app, args)
    assert rejected.exit_code == 2
    assert "requires --authorized" in rejected.output
    result = cli.invoke(app, [*args, "--authorized"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == {
        "mode": "offline_evidence_preflight",
        "tool": "httpx",
        "assessment_id": str(case.first),
        "scope_revision": 1,
        "validated_targets": 1,
    }
    assert case.path.read_bytes() == before
    assert not journal.exists()
    forbidden.assert_not_called()


@pytest.mark.parametrize(
    ("tool", "target", "error"),
    [
        ("nmap", "198.51.100.10", ScopeViolationError),
        ("nmap", "192.0.2.0/24", ConfigurationError),
        ("nmap", "fe80::1%7", ConfigurationError),
        ("nmap", "127.1", ConfigurationError),
        ("subfinder", "other.test", ScopeViolationError),
        ("subfinder", "https://example.test", ConfigurationError),
        ("httpx", NONE, ScopeViolationError),
    ],
)
def test_preflight_rejects_unsupported_and_out_of_scope_targets(
    preflight_evidence: Evidence, tool: str, target: str, error: type[Exception]
) -> None:
    case = preflight_evidence
    store = ScopeReview(case.path, read_only=True, initialize=False)
    with pytest.raises(error):
        preflight_capture_targets(tool, store, case.first, [target])


def test_preflight_checks_every_target_and_bounds_count(preflight_evidence: Evidence) -> None:
    case = preflight_evidence
    store = ScopeReview(case.path, read_only=True, initialize=False)
    assert preflight_capture_targets("nmap", store, case.first, ["192.0.2.10"] * 32) == (1, 1)
    assert preflight_capture_targets("subfinder", store, case.first, ["example.test"]) == (1, 1)
    with pytest.raises(ScopeViolationError):
        preflight_capture_targets("nmap", store, case.first, ["192.0.2.10", "198.51.100.10"])
    for targets in ([], ["192.0.2.10"] * 33):
        with pytest.raises(ConfigurationError, match="1 to 32"):
            preflight_capture_targets("nmap", store, case.first, targets)
    with pytest.raises(ConfigurationError, match="expected revision"):
        preflight_capture_targets("nmap", store, case.first, ["192.0.2.10"], expected_revision=2)


def test_httpx_retained_hostnames_are_assessment_local(preflight_evidence: Evidence) -> None:
    case = preflight_evidence
    store = ScopeReview(case.path, read_only=True, initialize=False)
    assert preflight_capture_targets("httpx", store, case.first, [OFFLINE]) == (1, 1)
    with pytest.raises(ScopeViolationError, match="previously accepted"):
        preflight_capture_targets("httpx", store, case.second, [OFFLINE])


def test_preflight_rechecks_approval_and_detects_changed_pinned_scope(
    preflight_evidence: Evidence, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = preflight_evidence
    unavailable = case.now + timedelta(days=1)
    store = ScopeReview(case.path, read_only=True, initialize=False, clock=lambda: unavailable)
    with pytest.raises(AuthorizationError):
        preflight_capture_targets("nmap", store, case.first, ["192.0.2.10"])
    clock = Mock(side_effect=[case.now, unavailable])
    store = ScopeReview(case.path, read_only=True, initialize=False, clock=clock)
    with pytest.raises(AuthorizationError):
        preflight_capture_targets("nmap", store, case.first, ["192.0.2.10"])
    assert clock.call_count == 2
    store = ScopeReview(case.path, read_only=True, initialize=False)
    pinned = store.active_evidence_scope(case.first)
    recheck = Mock(side_effect=[pinned, replace(pinned, revision=2)])
    monkeypatch.setattr(store, "active_evidence_scope", recheck)
    with pytest.raises(ScopeViolationError, match="changed during"):
        preflight_capture_targets("nmap", store, case.first, ["192.0.2.10"])


def test_preflight_rejects_unavailable_assessment_and_wal_database(
    preflight_evidence: Evidence, tmp_path: Path
) -> None:
    case = preflight_evidence
    store = ScopeReview(case.path, read_only=True, initialize=False)
    with pytest.raises(AuthorizationError):
        preflight_capture_targets("nmap", store, uuid4(), ["192.0.2.10"])
    wal = tmp_path / "wal.sqlite3"
    wal.write_bytes(case.path.read_bytes())
    with closing(sqlite3.connect(wal)) as connection:
        assert connection.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
    before = wal.read_bytes()
    cli = CliRunner()
    result = cli.invoke(
        app,
        [
            "tool-evidence",
            "preflight",
            "nmap",
            "--scope-db",
            str(wal),
            "--assessment-id",
            str(case.first),
            "--target",
            "192.0.2.10",
            "--authorized",
        ],
    )
    assert result.exit_code == 1
    assert "rollback-journal" in result.output
    assert wal.read_bytes() == before
    assert not wal.with_name("wal.sqlite3-shm").exists()
