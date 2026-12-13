"""Collect one assessment's report data in an authorized read transaction."""

import re
import sqlite3
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote, urlsplit
from uuid import UUID

from autorecon.core.exceptions import StorageError
from autorecon.core.scope import canonical_host, canonical_web_origin
from autorecon.dashboard_api.schemas import AUDIT_KINDS, AUDIT_REASONS
from autorecon.models.directory_observations import canonical_directory_path
from autorecon.models.http_observations import HTTPMetadata
from autorecon.storage.assessment_history import AssessmentHistory, _state, _validate_operator
from autorecon.storage.database import read_schema_version

REPORT_VERSION = 1
MAX_ROWS = 25_000
EVIDENCE_COLUMNS = {
    "hostnames": (
        "hostname",
        "original_hostname",
        "source",
        "observed_at",
    ),
    "http": (
        "hostname",
        "scheme",
        "port",
        "outcome",
        "http_status",
        "error_category",
        "final_origin",
        "observed_at",
        "imported_at",
        "source",
        "metadata",
    ),
    "ports": (
        "target",
        "port",
        "protocol",
        "state",
        "observed_at",
        "imported_at",
        "source",
        "evidence_ref",
    ),
    "directories": (
        "hostname",
        "original_url",
        "original_path",
        "normalized_url",
        "normalized_path",
        "reported_status_code",
        "reported_content_length",
        "content_type",
        "classification",
        "observed_at",
        "imported_at",
        "source",
        "evidence_ref",
    ),
}
_TABLES = {
    "hostnames": "hostname_observations",
    "http": "http_observations",
    "ports": "port_observations",
    "directories": "directory_observations",
}
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_MEDIA_TYPE = re.compile(r"[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]*/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]*")
_SENSITIVE_PATH = re.compile(
    r"(?i)(?:^|[/_.=-])(?:token|password|secret|credential|api[-_]?key|session|authorization)"
    r"(?:$|[/_.=-])"
)
_ENUMS = {
    "scheme": {"http", "https"},
    "protocol": {"tcp"},
    "state": {"open", "closed", "filtered", "unknown"},
    "outcome": {"reachable", "unreachable", "failed"},
    "classification": {
        "reported_found",
        "reported_not_found",
        "reported_forbidden",
        "reported_redirect",
        "reported_error",
        "unknown",
    },
    "error_category": {
        "dns_failed",
        "dns_timeout",
        "connection_refused",
        "network_unreachable",
        "timeout",
        "connection_failed",
        "tls_invalid",
        "tls_expired",
    },
}
_NEW_AUDIT_REASONS = {
    "port_observation_accepted",
    "duplicate_port_observation",
    "directory_observation_accepted",
    "duplicate_directory_observation",
    "assessment_mismatch",
    "scope_revision_mismatch",
    "target_mismatch",
    "observation_outside_approval",
    "path_mismatch",
    "invalid_path",
    "invalid_target_url",
    "invalid_json",
    "missing_field",
    "unsupported_field",
    "invalid_directory_record",
    "invalid_port_record",
    "invalid_assessment_id",
    "invalid_schema_version",
    "invalid_scope_revision",
    "invalid_port",
    "invalid_protocol",
    "invalid_state",
    "invalid_source",
    "invalid_observed_at",
    "invalid_reported_status_code",
    "invalid_reported_content_length",
    "invalid_content_type",
    "invalid_evidence_ref",
    "assessment_completed",
    "assessment_cancelled",
    "assessment_archived",
    "assessment_audit_cleanup",
}
_METHODOLOGY = (
    "This assessment summarizes stored, externally supplied evidence from local imports.",
    "Pinned scope validation checks eligibility for import. It does not verify the observation.",
    "Coverage counts describe available records, not the number of assets tested.",
    "Empty evidence categories mean no records were available for this snapshot.",
    "Vulnerability severity is Unclassified. Imported states and status codes do not establish "
    "exploitability, impact, or security posture. This report performs no live verification.",
)


def _reason(value: object) -> str:
    return value if value in AUDIT_REASONS or value in _NEW_AUDIT_REASONS else "unrecognized"


def _path(value: str) -> str:
    canonical_directory_path(value)
    return "[redacted]" if _SENSITIVE_PATH.search(unquote(value)) else value


def _value(key: str, value: object) -> str | int | None:
    if key in _ENUMS:
        return value if value in _ENUMS[key] else None
    if type(value) is int:
        if key in {"http_status", "reported_status_code"} and 100 <= value <= 599:
            return value
        if key == "port" and 1 <= value <= 65535:
            return value
        if key == "reported_content_length" and value >= 0:
            return value
        return None
    if not isinstance(value, str) or len(value) > 2_048 or not value.isprintable():
        return None
    try:
        if key in {"hostname", "original_hostname", "target"}:
            canonical_host(value)
            return value
        if key == "content_type":
            return value if _MEDIA_TYPE.fullmatch(value) else None
        if key in {"source", "evidence_ref"}:
            return value if _LABEL.fullmatch(value) else None
        if key.endswith("_at"):
            stamp = datetime.fromisoformat(value)
            return stamp.isoformat() if stamp.utcoffset() is not None else None
        if key.endswith("_path"):
            return _path(value)
        if key in {"original_url", "normalized_url", "final_origin"}:
            if "?" in value or "#" in value:
                return None
            canonical_web_origin(value)
            path = urlsplit(value).path
            if key == "final_origin" and path not in {"", "/"}:
                return None
            return "[redacted]" if path and _path(path) == "[redacted]" else value
    except ValueError:
        pass
    return None


def _evidence_row(category: str, row: sqlite3.Row, batches: dict[str, str]) -> dict:
    fields = {key: _value(key, row[key]) for key in EVIDENCE_COLUMNS[category] if key != "metadata"}
    if category == "http":
        fields["url"] = (
            f"{fields['scheme']}://{fields['hostname']}:{fields['port']}"
            if fields["scheme"] and fields["hostname"] and fields["port"]
            else None
        )
        try:
            metadata = HTTPMetadata.model_validate_json(row["metadata"] or "{}")
        except ValueError:
            metadata = HTTPMetadata()
        fields["response_time_ms"] = metadata.response_time_ms
        fields["content_type"] = _value("content_type", metadata.content_type)
        fields["tls_reported_valid"] = metadata.tls_valid
        fields["tls_reported_expires_at"] = (
            metadata.tls_expires_at.isoformat() if metadata.tls_expires_at else None
        )
    kind = {"hostnames": "hostname", "ports": "port", "directories": "directory"}.get(
        category, category
    )
    batch = row["import_batch_id"]
    fields["import_batch_id"] = batch if batches.get(batch) == kind else None
    fields["validation_status"] = "accepted_for_import"
    return fields


def _limited(connection: sqlite3.Connection, query: str, *args: object) -> list[sqlite3.Row]:
    rows = connection.execute(query + " LIMIT ?", (*args, MAX_ROWS + 1)).fetchall()
    if len(rows) > MAX_ROWS:
        raise StorageError("A report section exceeds the supported snapshot row limit.")
    return rows


def _evidence(
    history: AssessmentHistory,
    connection: sqlite3.Connection,
    assessment: str,
    revision: int,
    batches: dict[str, str],
    *,
    migrated: bool,
) -> dict:
    result = {}
    for category, table in _TABLES.items():
        if not history._store._has_table(connection, table):
            result[category] = []
            continue
        columns = ", ".join(
            f"CASE WHEN length(CAST({key} AS BLOB)) <= 8192 THEN {key} END AS {key}"
            for key in EVIDENCE_COLUMNS[category]
        )
        binding = "import_batch_id" if migrated else "NULL AS import_batch_id"
        where = "assessment_id = ?"
        args = (assessment,)
        if category in {"ports", "directories"}:
            where += " AND scope_revision = ?"
            args += (revision,)
        rows = _limited(
            connection,
            f"SELECT {columns}, {binding} FROM {table} WHERE {where} ORDER BY rowid",
            *args,
        )
        result[category] = [_evidence_row(category, row, batches) for row in rows]
    return result


def collect_report(
    database: Path,
    assessment_id: UUID,
    operator_id: UUID,
    *,
    acknowledged: bool,
) -> dict:
    """Return a bounded, stable snapshot. Rendering occurs after the reader closes."""
    _validate_operator(operator_id, acknowledged)
    history = AssessmentHistory(database)
    with history._read_history() as connection:
        revision = history._owned_revision(connection, assessment_id, operator_id)
        assessment = str(assessment_id)
        version = read_schema_version(connection)
        status = _state(connection, assessment_id).value if version else "active"
        events = _limited(
            connection,
            """SELECT occurred_at, kind, reason, allowed, """
            + ("import_batch_id" if version else "NULL AS import_batch_id")
            + """ FROM audit_events WHERE assessment_id = ? AND scope_id = ? AND revision = ?
                ORDER BY event_id""",
            assessment,
            str(revision.scope_id),
            revision.revision,
        )
        batch_rows = (
            _limited(
                connection,
                """SELECT batch_id, evidence_kind, imported_at,
                CASE WHEN length(context) <= 16384 THEN context ELSE '{}' END AS context,
                CASE WHEN length(summary) <= 100000 THEN summary ELSE '{}' END AS summary,
                CASE WHEN length(rejection_reasons) <= 16384 THEN rejection_reasons
                     ELSE '{}' END AS rejection_reasons
                FROM import_batches WHERE assessment_id = ? AND scope_revision = ?
                AND fingerprint IS NOT NULL ORDER BY imported_at, batch_id""",
                assessment,
                revision.revision,
            )
            if version
            else []
        )
        imports = [
            {
                "batch_id": str(item.batch_id),
                "evidence_kind": item.evidence_kind,
                "imported_at": item.imported_at.isoformat(),
                "sources": list(item.sources),
                "accepted": item.accepted,
                "rejected": item.rejected,
                "duplicates": item.duplicates,
                "rejection_reasons": {
                    _reason(key): value for key, value in item.rejection_reasons.items()
                },
            }
            for row in batch_rows
            for item in (history._import_summary(row, assessment_id, revision.revision),)
        ]
        batch_ids = {item["batch_id"]: item["evidence_kind"] for item in imports}
        evidence = _evidence(
            history, connection, assessment, revision.revision, batch_ids, migrated=bool(version)
        )
        lifecycle = [
            (event["reason"], _value("occurred_at", event["occurred_at"]))
            for event in events
            if event["kind"] == "assessment_lifecycle" and event["allowed"] == 1
        ]
        created_at = next(
            (
                _value("occurred_at", e["occurred_at"])
                for e in events
                if e["kind"] == "authorization"
                and e["reason"] == "assessment_acknowledged"
                and e["allowed"] == 1
            ),
            None,
        )
    audit = [
        {
            "occurred_at": _value("occurred_at", e["occurred_at"]),
            "kind": e["kind"]
            if e["kind"] in AUDIT_KINDS
            or e["kind"] in {"directory_import", "port_import", "assessment_lifecycle"}
            else "unrecognized",
            "reason": _reason(e["reason"]),
            "allowed": e["allowed"] == 1 if e["allowed"] is not None else None,
            "import_batch_id": e["import_batch_id"]
            if e["import_batch_id"] in batch_ids
            and e["kind"] == f"{batch_ids[e['import_batch_id']]}_import"
            else None,
        }
        for e in events
    ]
    counts = {kind: len(records) for kind, records in evidence.items()}
    return {
        "report_schema_version": REPORT_VERSION,
        "assessment": {
            "assessment_id": assessment,
            "state": status,
            "scope_revision": revision.revision,
            "scope_id": str(revision.scope_id),
            "approved_at": revision.approved_at.isoformat(),
            "approval_expires_at": revision.expires_at.isoformat(),
            "created_at": created_at,
            "completed_at": next(
                (stamp for kind, stamp in lifecycle if kind == "assessment_completed"), None
            ),
            "last_transition_at": lifecycle[-1][1] if lifecycle else None,
        },
        "authorized_scope": revision.rules.model_dump(mode="json"),
        "executive_summary": {
            "purpose": "Review available evidence for the selected assessment.",
            "evidence_counts": counts,
            "absent_categories": [kind for kind, count in counts.items() if count == 0],
            "reported_open_ports": sum(row["state"] == "open" for row in evidence["ports"]),
            "reported_http_responses": sum(
                row["http_status"] is not None for row in evidence["http"]
            ),
            "import_batches": len(imports),
            "rejected_import_records": sum(batch["rejected"] for batch in imports),
            "vulnerability_severity": "Unclassified",
        },
        "methodology": list(_METHODOLOGY),
        "evidence": evidence,
        "imports": imports,
        "audit": audit,
    }
