"""Validate and store normalized offline directory evidence."""

import sqlite3
from urllib.parse import urlsplit

from autorecon.core.exceptions import ScopeViolationError, TargetValidationError
from autorecon.core.scope import ScopePolicy, canonical_host, canonical_web_origin
from autorecon.models.directory_observations import DirectoryObservation, canonical_directory_path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS directory_observations (
    observation_id INTEGER PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    scope_revision INTEGER NOT NULL,
    hostname TEXT NOT NULL,
    original_url TEXT NOT NULL,
    original_path TEXT NOT NULL,
    normalized_url TEXT NOT NULL,
    normalized_path TEXT NOT NULL,
    reported_status_code INTEGER CHECK (reported_status_code BETWEEN 100 AND 599),
    reported_content_length INTEGER CHECK (reported_content_length >= 0),
    content_type TEXT,
    classification TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    imported_at TEXT NOT NULL,
    source TEXT NOT NULL,
    evidence_ref TEXT,
    FOREIGN KEY (assessment_id, scope_revision)
        REFERENCES scope_assessments (assessment_id, revision)
)
"""


def create_directory_table(connection: sqlite3.Connection) -> None:
    connection.execute(_SCHEMA)
    connection.execute(
        """CREATE UNIQUE INDEX IF NOT EXISTS directory_observations_identity
        ON directory_observations (
            assessment_id, scope_revision, original_url, original_path, observed_at, source,
            COALESCE(reported_status_code, 0), COALESCE(reported_content_length, -1),
            COALESCE(content_type, ''), COALESCE(evidence_ref, '')
        )"""
    )


def directory_target(value: str, policy: ScopePolicy) -> tuple[str, str | None]:
    """Check the optional import restriction and return its host and optional origin."""
    try:
        if "://" in value:
            if "?" in value or "#" in value or urlsplit(value).path not in ("", "/"):
                raise ValueError("Expected an origin without a path.")
            origin, host = canonical_web_origin(value)
        else:
            origin, host = None, canonical_host(value)
    except ValueError:
        raise TargetValidationError(
            "Supply a single hostname, IP address, or HTTP(S) origin."
        ) from None
    if not policy.target(origin or host).allowed:
        raise ScopeViolationError("The target is outside approved scope.")
    return host, origin


def directory_location(
    item: DirectoryObservation, policy: ScopePolicy, target: tuple[str, str | None] | None
) -> tuple[tuple[str, str, str] | None, str]:
    """Validate requested URL coherence and return canonical stored location fields."""
    try:
        if "?" in item.target_url or "#" in item.target_url:
            return None, "invalid_target_url"
        origin, host = canonical_web_origin(item.target_url)
        url_path = urlsplit(item.target_url).path
    except ValueError:
        return None, "invalid_target_url"
    try:
        path = canonical_directory_path(item.path)
        if url_path and canonical_directory_path(url_path) != path:
            return None, "path_mismatch"
    except ValueError:
        return None, "invalid_path"
    decision = policy.target(origin)
    if not decision.allowed:
        return None, decision.reason
    if target is not None and (target[0] != host or target[1] not in (None, origin)):
        return None, "target_mismatch"
    return (host, origin + path, path), "directory_observation_accepted"


def directory_observation_exists(
    connection: sqlite3.Connection, item: DirectoryObservation
) -> bool:
    return (
        connection.execute(
            """SELECT 1 FROM directory_observations
            WHERE assessment_id = ? AND scope_revision = ? AND original_url = ?
              AND original_path = ? AND observed_at = ? AND source = ?
              AND COALESCE(reported_status_code, 0) = ?
              AND COALESCE(reported_content_length, -1) = ?
              AND COALESCE(content_type, '') = ? AND COALESCE(evidence_ref, '') = ?""",
            (
                str(item.assessment_id),
                item.scope_revision,
                item.target_url,
                item.path,
                item.observed_at.isoformat(timespec="microseconds"),
                item.source,
                item.reported_status_code or 0,
                -1 if item.reported_content_length is None else item.reported_content_length,
                item.content_type or "",
                item.evidence_ref or "",
            ),
        ).fetchone()
        is not None
    )


def save_directory_observation(
    connection: sqlite3.Connection,
    item: DirectoryObservation,
    location: tuple[str, str, str],
    imported_at: str,
) -> int | None:
    return connection.execute(
        """INSERT INTO directory_observations (
            assessment_id, scope_revision, hostname, normalized_url, normalized_path,
            original_url, original_path, reported_status_code, reported_content_length,
            content_type, classification, observed_at, imported_at, source, evidence_ref
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            str(item.assessment_id),
            item.scope_revision,
            *location,
            item.target_url,
            item.path,
            item.reported_status_code,
            item.reported_content_length,
            item.content_type,
            item.reported_classification,
            item.observed_at.isoformat(timespec="microseconds"),
            imported_at,
            item.source,
            item.evidence_ref,
        ),
    ).lastrowid
