"""Bounded, assessment-scoped read models for the dashboard intelligence views."""

import sqlite3
from dataclasses import dataclass
from datetime import date, timedelta
from hashlib import sha256
from typing import Annotated, Literal, Self
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import BaseModel, Field, field_validator, model_validator

from autorecon import __version__
from autorecon.core.scope import DomainRule, ScopeRules, canonical_host, canonical_web_origin
from autorecon.dashboard_api.database import DashboardConnection
from autorecon.dashboard_api.repository import DashboardRepository, _reported_time
from autorecon.dashboard_api.schemas import (
    APPROVAL_REASONS,
    AUDIT_KINDS,
    AssessmentSummary,
    Page,
    PagingQuery,
    source_label,
    utc_text,
)
from autorecon.reporting.snapshot import _path, _reason

TIMELINE_LIMIT = 100
ACTIVITY_LIMIT = 90
DOMAIN_LIMIT = 100
EvidenceKind = Literal["hostname", "http", "port", "directory"]
PortState = Literal["open", "closed", "filtered", "unknown"]
LifecycleState = Literal["active", "completed", "cancelled", "archived"]
_PORT_STATES = ("open", "closed", "filtered", "unknown")
_LIFECYCLE = ("active", "completed", "cancelled", "archived")
_STATUS_FAMILIES = ("2xx", "3xx", "4xx", "5xx", "other")
_IMPORT_KINDS = {"hostname_import", "http_import", "port_import", "directory_import"}
_AUDIT_KINDS = AUDIT_KINDS | _IMPORT_KINDS | {"assessment_lifecycle", "import_batch"}
_DUPLICATE_REASONS = {
    "duplicate",
    "duplicate_port_observation",
    "duplicate_directory_observation",
}
_INVALID_REASONS = {
    "invalid_hostname",
    "invalid_http_observation",
    "invalid_target_url",
    "invalid_path",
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
}


@dataclass(frozen=True)
class Dataset:
    table: str
    host: str = "hostname"
    status: str = "NULL"
    state: str = "NULL"
    port: str = "NULL"
    original: str = "NULL"
    normalized: str = "NULL"
    origin: str = "NULL"
    revision_bound: bool = False


_DATASETS = {
    "hostname": Dataset(
        "hostname_observations", original="original_hostname", normalized="hostname"
    ),
    "http": Dataset(
        "http_observations", status="http_status", state="outcome", port="port", origin="scheme"
    ),
    "port": Dataset(
        "port_observations",
        host="target",
        state="state",
        port="port",
        normalized="target",
        revision_bound=True,
    ),
    "directory": Dataset(
        "directory_observations",
        status="reported_status_code",
        original="original_path",
        normalized="normalized_path",
        origin="normalized_url",
        revision_bound=True,
    ),
}


class EvidenceQuery(PagingQuery):
    kind: Literal["all", "hostname", "http", "port", "directory"] = "all"
    q: Annotated[str, Field(min_length=1, max_length=253)] | None = None
    status: Annotated[int, Field(ge=100, le=599)] | None = None
    state: PortState | None = None
    source: Annotated[str, Field(min_length=1, max_length=64)] | None = None
    batch: UUID | None = None
    start: date | None = None
    end: date | None = None
    validation: Literal["accepted", "rejected"] | None = None
    record: (
        Annotated[
            str, Field(pattern=r"^(?:hostname:[0-9a-f]{64}|(?:http|port|directory):[0-9]{1,19})$")
        ]
        | None
    ) = None

    @field_validator("source")
    @classmethod
    def valid_source(cls, value: str | None) -> str | None:
        if value is not None and source_label(value) is None:
            raise ValueError("Expected a source label.")
        return value

    @field_validator("start", "end", mode="before")
    @classmethod
    def valid_day(cls, value: object) -> object:
        if value is not None and (not isinstance(value, str) or len(value) != 10):
            raise ValueError("Expected an ISO calendar date.")
        return value

    @model_validator(mode="after")
    def valid_range(self) -> Self:
        if (
            self.start is not None
            and self.end is not None
            and (not timedelta() <= self.end - self.start <= timedelta(days=366))
        ):
            raise ValueError("Expected a date range of up to 366 days.")
        if self.end == date.max:
            raise ValueError("End date exceeds the supported range.")
        return self


class EvidenceRow(BaseModel):
    id: str
    kind: EvidenceKind
    hostname: str
    original: str | None
    normalized: str | None
    source: str | None
    batch_id: UUID | None
    timestamp: str | None
    status: int | None
    state: str | None
    port: int | None
    origin: str | None
    validation_status: Literal["accepted"] = "accepted"


class EvidencePage(Page[EvidenceRow]):
    assessment_id: UUID
    revision: int


class ActivityDay(BaseModel):
    date: date
    imports: int
    evidence: int


class TimelineEvent(BaseModel):
    id: str
    timestamp: str
    category: str
    outcome: Literal["allowed", "denied", "unrecorded"]
    reason: str
    batch_id: UUID | None


class IntelligenceSummary(BaseModel):
    assessment_id: UUID
    revision: int
    state: LifecycleState | None
    counts: dict[str, int]
    assessments: dict[str, int]
    http_status: dict[str, int]
    port_states: dict[str, int]
    directory_status: dict[str, int]
    activity: list[ActivityDay]
    activity_limited: bool
    timeline: list[TimelineEvent]
    timeline_limited: bool
    approved_domains: list[DomainRule]
    domains_limited: bool
    latest_activity: str | None
    created_at: str | None


class SystemHealth(BaseModel):
    status: Literal["ok"] = "ok"
    schema_version: int
    size_bytes: int
    api_version: str
    counts: dict[str, int]
    integrity: None = None


def _filter_revision(assessment: AssessmentSummary, dataset: Dataset) -> tuple[str, list]:
    where = "e.assessment_id = ?"
    params = [str(assessment.assessment_id)]
    if dataset.revision_bound:
        where += " AND e.scope_revision = ?"
        params.append(assessment.revision)
    return where, params


def _safe_path(value: object) -> str | None:
    if isinstance(value, str) and len(value) <= 2048:
        try:
            return _path(value)
        except ValueError:
            pass
    return None


def _safe_host(value: object) -> str | None:
    if isinstance(value, str) and len(value) <= 254:
        try:
            return canonical_host(value)
        except ValueError:
            pass
    return None


def _safe_uuid(value: object) -> UUID | None:
    try:
        return UUID(value) if isinstance(value, str) and len(value) == 36 else None
    except ValueError:
        return None


def _safe_timestamp(value: object) -> str | None:
    stamp = _reported_time(value)
    return utc_text(stamp) if stamp is not None else None


def _safe_status(value: object, low: int, high: int) -> int | None:
    return value if type(value) is int and low <= value <= high else None


def _safe_origin(value: str, hostname: str) -> str | None:
    if len(value) > 4096 or "?" in value or "#" in value:
        return None
    try:
        origin, observed_host = canonical_web_origin(value)
    except ValueError:
        return None
    return origin if observed_host == hostname else None


def _present(conn: DashboardConnection, dataset: Dataset) -> bool:
    return not dataset.revision_bound or dataset.table in conn.optional_tables


def _batch_link(
    conn: DashboardConnection,
    table: str,
    revision: int,
    evidence_kind: str | None = None,
) -> tuple[str, str, list]:
    if "import_batches" not in conn.optional_tables or table not in conn.linked_tables:
        return "", "NULL", []
    kind = (
        "b.evidence_kind = ?"
        if evidence_kind is not None
        else ("e.kind = b.evidence_kind || '_import'")
    )
    join = (
        "LEFT JOIN import_batches b ON b.batch_id = e.import_batch_id "
        f"AND b.assessment_id = e.assessment_id AND b.scope_revision = ? AND {kind}"
    )
    return join, "b.batch_id", [revision] + ([evidence_kind] if evidence_kind else [])


def _project_evidence(row: sqlite3.Row, kind: EvidenceKind) -> EvidenceRow:
    normalized_host = _safe_host(row["hostname"]) or ""
    port = _safe_status(row["port"], 1, 65535)
    origin = None
    original = None
    normalized = None
    state = None
    if kind == "hostname":
        observed = row["original"]
        if normalized_host and _safe_host(observed) == normalized_host:
            original = observed
        normalized = normalized_host
        identity = "\0".join((normalized_host, original or "", source_label(row["source"]) or ""))
        identifier = sha256(identity.encode()).hexdigest()
    else:
        identifier = str(row["id"])
    if kind == "http":
        scheme = row["origin"]
        if scheme in {"http", "https"} and normalized_host and port:
            authority = f"[{normalized_host}]" if ":" in normalized_host else normalized_host
            origin = _safe_origin(f"{scheme}://{authority}:{port}", normalized_host)
        normalized = origin
        state = row["state"] if row["state"] in {"reachable", "unreachable", "failed"} else None
    if kind == "port":
        normalized = normalized_host
        state = row["state"] if row["state"] in _PORT_STATES else "other"
    if kind == "directory":
        original = _safe_path(row["original"])
        normalized = _safe_path(row["normalized"])
        uri = row["origin"]
        if isinstance(uri, str) and normalized_host:
            origin = _safe_origin(uri, normalized_host)
            if origin is not None and _safe_path(urlsplit(uri).path) != normalized:
                origin = None
    return EvidenceRow(
        id=f"{kind}:{identifier}",
        kind=kind,
        hostname=normalized_host,
        original=original,
        normalized=normalized,
        source=source_label(row["source"]),
        batch_id=_safe_uuid(row["batch_id"]),
        timestamp=_safe_timestamp(row["observed_at"]),
        status=_safe_status(row["status"], 100, 599),
        state=state,
        port=port,
        origin=origin,
    )


def evidence_page(
    conn: DashboardConnection,
    assessment_id: UUID,
    query: EvidenceQuery,
) -> EvidencePage:
    assessment = DashboardRepository(conn).assessment(assessment_id)
    items, total = evidence_window(conn, assessment, query, query.page_size)
    return EvidencePage(
        assessment_id=assessment_id,
        revision=assessment.revision,
        items=items,
        total=total,
        page=query.page,
        page_size=query.page_size,
    )


def evidence_window(
    conn: DashboardConnection,
    assessment: AssessmentSummary,
    query: EvidenceQuery,
    limit: int,
    *,
    offset: int | None = None,
    utc_dates: bool = False,
) -> tuple[list[EvidenceRow], int]:
    if query.validation == "rejected":
        return [], 0
    parts = [
        _evidence_query(conn, assessment, query, kind, dataset, utc_dates=utc_dates)
        for kind, dataset in _DATASETS.items()
        if (query.kind == "all" or query.kind == kind)
        and (query.record is None or query.record.startswith(f"{kind}:"))
        and _present(conn, dataset)
        and (query.status is None or dataset.status != "NULL")
        and (query.state is None or kind == "port")
    ]
    if not parts:
        return [], 0
    sql = " UNION ALL ".join(part[0] for part in parts)
    params = [value for _, bindings in parts for value in bindings]
    if query.record and query.record.startswith("hostname:"):
        rows = conn.execute(
            f"SELECT * FROM ({sql}) "
            "ORDER BY observed_at DESC, hostname, source, original LIMIT 1000",
            params,
        )
        for row in rows:
            evidence = _project_evidence(row, "hostname")
            if evidence.id == query.record:
                return ([evidence] if query.page == 1 else []), 1
        return [], 0
    total = conn.execute(f"SELECT COUNT(*) FROM ({sql})", params).fetchone()[0]
    utc_order = f"{reported_day('observed_at')} DESC, " if utc_dates else ""
    rows = conn.execute(
        f"""SELECT * FROM ({sql})
            ORDER BY {utc_order}observed_at DESC, kind, hostname, source, original, id
            LIMIT ? OFFSET ?""",
        [*params, limit, offset if offset is not None else (query.page - 1) * query.page_size],
    )
    return [_project_evidence(row, row["kind"]) for row in rows], total


def reported_day(column: str) -> str:
    """Produce a UTC date expression for a fixed, timezone-aware timestamp column."""
    return (
        f"CASE WHEN length({column}) BETWEEN 20 AND 64 AND substr({column},11,1)='T' "
        f"AND date({column}) IS NOT NULL "
        f"AND substr({column},1,4) BETWEEN '0001' AND '9999' "
        f"AND substr({column},12,2) BETWEEN '00' AND '23' "
        f"AND date(substr({column},1,10),'+0 days')=substr({column},1,10) THEN CASE "
        f"WHEN substr({column},-1)='Z' THEN date(substr({column},1,19)||'Z') "
        f"WHEN substr({column},-6,1) IN ('+','-') "
        f"THEN date(substr({column},1,19)||substr({column},-6)) END END"
    )


def _evidence_query(
    conn: DashboardConnection,
    assessment: AssessmentSummary,
    query: EvidenceQuery,
    kind: str,
    dataset: Dataset,
    *,
    utc_dates: bool = False,
) -> tuple[str, list]:
    where, scope = _filter_revision(assessment, dataset)
    join, binding, prefix = _batch_link(conn, dataset.table, assessment.revision, kind)
    params = [*prefix, *scope]
    conditions = [where]
    if query.record is not None and kind != "hostname":
        conditions.append("e.observation_id = ?")
        params.append(query.record.split(":", 1)[1])
    if query.q:
        conditions.append(f"instr(lower(e.{dataset.host}), lower(?)) > 0")
        params.append(query.q)
    if query.status is not None:
        conditions.append(f"e.{dataset.status} = ?")
        params.append(query.status)
    if query.state is not None:
        conditions.append("e.state = ?")
        params.append(query.state)
    if query.source is not None:
        conditions.append("e.source = ?")
        params.append(query.source)
    if query.batch is not None:
        conditions.append(f"{binding} = ?")
        params.append(str(query.batch))
    day = reported_day("e.observed_at") if utc_dates else "e.observed_at"
    if query.start is not None:
        conditions.append(f"({day}) >= ?")
        params.append(query.start.isoformat())
    if query.end is not None:
        conditions.append(f"({day}) < ?")
        params.append((query.end + timedelta(days=1)).isoformat())

    statement = f"FROM {dataset.table} e {join} WHERE " + " AND ".join(conditions)
    identifier = "0" if kind == "hostname" else "e.observation_id"

    def field(name: str) -> str:
        return f"e.{name}" if name != "NULL" else "NULL"

    return (
        f"""SELECT '{kind}' AS kind, {identifier} AS id,
              e.{dataset.host} AS hostname, e.source, e.observed_at,
              {field(dataset.status)} AS status, {field(dataset.state)} AS state,
              {field(dataset.port)} AS port, {field(dataset.origin)} AS origin,
              {field(dataset.original)} AS original, {field(dataset.normalized)} AS normalized,
              {binding} AS batch_id
            {statement}""",
        params,
    )


def _counts(
    conn: DashboardConnection,
    assessment: AssessmentSummary | None = None,
) -> dict[str, int]:
    answer = {}
    for name, dataset in zip(
        ("hostnames", "http", "ports", "directories"), _DATASETS.values(), strict=True
    ):
        table = "hostname_findings" if name == "hostnames" else dataset.table
        where, params = _filter_revision(assessment, dataset) if assessment else ("1", [])
        answer[name] = (
            conn.execute(
                f"SELECT COUNT(*) FROM {table} e WHERE {where}",
                params,
            ).fetchone()[0]
            if _present(conn, dataset)
            else 0
        )
    where = "WHERE assessment_id = ? AND scope_revision = ?" if assessment else ""
    params = (str(assessment.assessment_id), assessment.revision) if assessment else ()
    answer["batches"] = (
        conn.execute(
            f"SELECT COUNT(*) FROM import_batches {where}",
            params,
        ).fetchone()[0]
        if "import_batches" in conn.optional_tables
        else 0
    )
    return answer


def _statuses(
    conn: DashboardConnection,
    assessment: AssessmentSummary,
    dataset: Dataset,
) -> dict[str, int]:
    answer = dict.fromkeys(_STATUS_FAMILIES, 0)
    if not _present(conn, dataset):
        return answer
    where, params = _filter_revision(assessment, dataset)
    case = " ".join(
        f"WHEN e.{dataset.status} BETWEEN {digit * 100} AND {digit * 100 + 99} THEN '{digit}xx'"
        for digit in (2, 3, 4, 5)
    )
    answer.update(
        dict(
            conn.execute(
                f"SELECT CASE {case} ELSE 'other' END AS bucket, COUNT(*) "
                f"FROM {dataset.table} e WHERE {where} GROUP BY bucket",
                params,
            ).fetchall()
        )
    )
    return answer


def _port_states(conn: DashboardConnection, assessment: AssessmentSummary) -> dict[str, int]:
    answer = dict.fromkeys((*_PORT_STATES, "other"), 0)
    if "port_observations" in conn.optional_tables:
        answer.update(
            dict(
                conn.execute(
                    """SELECT CASE WHEN state IN ('open','closed','filtered','unknown')
                         THEN state ELSE 'other' END AS bucket, COUNT(*)
               FROM port_observations WHERE assessment_id = ? AND scope_revision = ?
               GROUP BY bucket""",
                    (str(assessment.assessment_id), assessment.revision),
                ).fetchall()
            )
        )
    return answer


def _lifecycle(
    conn: DashboardConnection,
    assessment: AssessmentSummary,
) -> tuple[LifecycleState | None, dict[str, int]]:
    answer = dict.fromkeys((*_LIFECYCLE, "unknown"), 0)
    if "assessment_lifecycle" not in conn.optional_tables:
        answer["unknown"] = conn.execute("SELECT COUNT(*) FROM scope_assessments").fetchone()[0]
        answer["total"] = answer["unknown"]
        return None, answer
    answer.update(
        dict(
            conn.execute(
                """SELECT CASE WHEN l.state IN ('completed','cancelled','archived') THEN l.state
                         WHEN l.state IS NULL THEN 'active' ELSE 'unknown' END AS bucket, COUNT(*)
           FROM scope_assessments a LEFT JOIN assessment_lifecycle l
           ON a.assessment_id = l.assessment_id GROUP BY bucket""",
            ).fetchall()
        )
    )
    answer["total"] = sum(answer.values())
    row = conn.execute(
        "SELECT state FROM assessment_lifecycle WHERE assessment_id = ?",
        (str(assessment.assessment_id),),
    ).fetchone()
    return (row[0] if row[0] in _LIFECYCLE else None) if row else "active", answer


def _quality(conn: DashboardConnection, assessment: AssessmentSummary) -> dict[str, int]:
    duplicate = ", ".join("?" for _ in _DUPLICATE_REASONS)
    invalid = ", ".join("?" for _ in _INVALID_REASONS)
    imports = ", ".join("?" for _ in _IMPORT_KINDS)
    row = conn.execute(
        f"""SELECT COALESCE(SUM(allowed=1 AND reason NOT IN ({duplicate})),0),
                COALESCE(SUM(allowed=0),0), COALESCE(SUM(reason IN ({duplicate})),0),
                COALESCE(SUM(allowed=0 AND reason IN ({invalid})),0)
            FROM audit_events WHERE assessment_id=? AND scope_id=? AND revision=?
              AND kind IN ({imports})""",
        (
            *_DUPLICATE_REASONS,
            *_DUPLICATE_REASONS,
            *_INVALID_REASONS,
            str(assessment.assessment_id),
            str(assessment.scope_id),
            assessment.revision,
            *_IMPORT_KINDS,
        ),
    ).fetchone()
    return dict(zip(("accepted", "rejected", "duplicates", "invalid"), tuple(row), strict=True))


def _activity(
    conn: DashboardConnection,
    assessment: AssessmentSummary,
) -> tuple[list[ActivityDay], bool]:
    statements = []
    params = []
    for dataset in _DATASETS.values():
        if _present(conn, dataset):
            where, capability_params = _filter_revision(assessment, dataset)
            statements.append(
                f"SELECT substr(e.observed_at,1,10) AS day, 0 AS i, COUNT(*) AS e "
                f"FROM {dataset.table} e WHERE {where} GROUP BY day"
            )
            params.extend(capability_params)
    if "import_batches" in conn.optional_tables:
        statements.append(
            "SELECT substr(imported_at,1,10) AS day, COUNT(*) AS i, 0 AS e "
            "FROM import_batches WHERE assessment_id = ? AND scope_revision = ? GROUP BY day"
        )
        params.extend((str(assessment.assessment_id), assessment.revision))
    query = " UNION ALL ".join(statements)
    rows = conn.execute(
        f"SELECT day, SUM(i), SUM(e) FROM ({query}) GROUP BY day ORDER BY day DESC LIMIT ?",
        [*params, ACTIVITY_LIMIT + 1],
    ).fetchall()
    return [
        ActivityDay(date=row[0], imports=row[1], evidence=row[2])
        for row in reversed(rows[:ACTIVITY_LIMIT])
    ], len(rows) > ACTIVITY_LIMIT


def _timeline(
    conn: DashboardConnection,
    assessment: AssessmentSummary,
    *,
    start: date | None = None,
    end: date | None = None,
    include_batches: bool = True,
    limit: int = TIMELINE_LIMIT,
) -> tuple[list[TimelineEvent], bool]:
    join, binding, prefix = _batch_link(conn, "audit_events", assessment.revision)
    statements = [
        f"""SELECT 'audit:' || e.event_id AS id, e.occurred_at AS timestamp,
                   e.kind AS category, e.reason, e.allowed, {binding} AS batch_id
            FROM audit_events e {join} WHERE e.scope_id = ? AND e.revision = ?
              AND (e.assessment_id = ? OR (e.assessment_id IS NULL AND e.allowed = 1
                AND e.kind IN ('authorization', 'scope_revision')
                AND e.reason IN ('initial_approval', 'scope_changed',
                                 'authorization_renewed', 'correction')))
        """
    ]
    params = [*prefix, str(assessment.scope_id), assessment.revision, str(assessment.assessment_id)]
    if start is not None and end is not None:
        statements[0] += f" AND ({reported_day('e.occurred_at')}) BETWEEN ? AND ?"
        params.extend((start.isoformat(), end.isoformat()))
    if include_batches and "import_batches" in conn.optional_tables:
        statements.append(
            """SELECT 'batch:' || batch_id AS id, imported_at AS timestamp,
                    'import_batch' AS category, 'import_recorded' AS reason, 1, batch_id
               FROM import_batches WHERE assessment_id = ? AND scope_revision = ?"""
        )
        params.extend((str(assessment.assessment_id), assessment.revision))
        if start is not None and end is not None:
            statements[-1] += f" AND ({reported_day('imported_at')}) BETWEEN ? AND ?"
            params.extend((start.isoformat(), end.isoformat()))
    rows = conn.execute(
        " UNION ALL ".join(statements) + " ORDER BY timestamp DESC, id DESC LIMIT ?",
        [*params, limit + 1],
    ).fetchall()
    events = []
    for row in rows[:limit]:
        stamp = _safe_timestamp(row["timestamp"])
        if stamp is None:
            continue
        category = row["category"] if row["category"] in _AUDIT_KINDS else "unrecognized"
        reason = "import_recorded" if category == "import_batch" else _reason(row["reason"])
        if row["reason"] in APPROVAL_REASONS:
            reason = row["reason"]
        events.append(
            TimelineEvent(
                id=row["id"]
                if category != "import_batch"
                else f"batch:{_safe_uuid(row['batch_id'])}",
                timestamp=stamp,
                category=category,
                reason=reason,
                outcome={0: "denied", 1: "allowed"}.get(row["allowed"], "unrecorded"),
                batch_id=_safe_uuid(row["batch_id"]),
            )
        )
    return events, len(rows) > limit


def approved_domains(
    conn: DashboardConnection, assessment: AssessmentSummary
) -> tuple[list[DomainRule], bool]:
    rules = conn.execute(
        """SELECT CASE WHEN length(rules) <= 65536 THEN rules ELSE '{}' END FROM scope_revisions
           WHERE scope_id = ? AND revision = ?""",
        (str(assessment.scope_id), assessment.revision),
    ).fetchone()[0]
    domains = ScopeRules.model_validate_json(rules).domains if rules != "{}" else ()
    return list(domains[:DOMAIN_LIMIT]), len(domains) > DOMAIN_LIMIT or rules == "{}"


def intelligence_summary(conn: DashboardConnection, assessment_id: UUID) -> IntelligenceSummary:
    assessment = DashboardRepository(conn).assessment(assessment_id)
    state, assessments = _lifecycle(conn, assessment)
    activity, activity_limited = _activity(conn, assessment)
    events, timeline_limited = _timeline(conn, assessment)
    domains, domains_limited = approved_domains(conn, assessment)
    return IntelligenceSummary(
        assessment_id=assessment_id,
        revision=assessment.revision,
        state=state,
        counts=_counts(conn, assessment) | _quality(conn, assessment),
        assessments=assessments,
        http_status=_statuses(conn, assessment, _DATASETS["http"]),
        port_states=_port_states(conn, assessment),
        directory_status=_statuses(conn, assessment, _DATASETS["directory"]),
        activity=activity,
        activity_limited=activity_limited,
        timeline=events,
        timeline_limited=timeline_limited,
        approved_domains=domains,
        domains_limited=domains_limited,
        latest_activity=events[0].timestamp if events else None,
        created_at=_safe_timestamp(assessment.assessment_started_at.isoformat())
        if assessment.assessment_started_at
        else None,
    )


def system_health(conn: DashboardConnection) -> SystemHealth:
    return SystemHealth(
        schema_version=conn.schema_version,
        size_bytes=conn.file_size,
        api_version=__version__,
        counts={"assessments": conn.execute("SELECT COUNT(*) FROM scope_assessments").fetchone()[0]}
        | _counts(conn),
    )
