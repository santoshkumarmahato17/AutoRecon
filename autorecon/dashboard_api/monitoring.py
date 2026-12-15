"""Read-only projection of retained monitoring evidence."""

from datetime import UTC, date, datetime, timedelta
from enum import StrEnum
from json import loads
from pathlib import Path
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import BaseModel, Field, field_validator, model_validator

from autorecon.config import MonitoringSettings
from autorecon.core.exceptions import StorageError
from autorecon.dashboard_api.database import DashboardConnection, ReadOnlyDatabase
from autorecon.dashboard_api.errors import DatabaseStatus, DatabaseUnavailable
from autorecon.dashboard_api.intelligence import _INVALID_REASONS, _safe_timestamp, _safe_uuid
from autorecon.dashboard_api.repository import DashboardRepository
from autorecon.dashboard_api.schemas import MAX_CALENDAR_DATES, PagingQuery, utc_text
from autorecon.storage.events import OPERATIONS, SUMMARIES, EventJournal, scope_key

SOURCE_LIMIT = 500
Category = Literal["assessment", "evidence", "database", "reporting", "system"]
Source = Literal["audit", "batch", "approval", "cli"]
Status = Literal["new", "reviewed", "resolved", "expired"]
EventType = Literal["audit", "operational", "notification"]


class Severity(StrEnum):
    INFO = "info"
    SUCCESS = "success"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


class MonitoringQuery(PagingQuery):
    assessment: UUID | None = None
    view: Literal["notifications", "timeline"] = "notifications"
    category: Category | None = None
    severity: Severity | None = None
    source: Source | None = None
    status: Status | None = None
    start: date | None = None
    end: date | None = None
    q: Annotated[str, Field(min_length=1, max_length=120)] | None = None
    order: Literal["newest", "oldest"] = "newest"

    @field_validator("start", "end", mode="before")
    @classmethod
    def iso_date(cls, value: object) -> object:
        if isinstance(value, str):
            parsed = date.fromisoformat(value)
            if value != parsed.isoformat():
                raise ValueError("Expected an ISO calendar date.")
            return parsed
        return value

    @model_validator(mode="after")
    def date_window(self) -> Self:
        if self.start and self.end and not 0 <= (self.end - self.start).days < MAX_CALENDAR_DATES:
            raise ValueError("Choose a chronological range of up to 366 calendar dates.")
        if self.end == date.max:
            raise ValueError("End date exceeds supported dates.")
        return self


class Rule(BaseModel, frozen=True):
    title: str
    category: Category
    severity: Severity
    description: str
    action: str


RULES = {
    "assessment_opened": Rule(
        title="Assessment created",
        category="assessment",
        severity=Severity.INFO,
        description="The operator acknowledged and opened the assessment.",
        action="Review the pinned scope.",
    ),
    "scope_revised": Rule(
        title="Scope revision recorded",
        category="assessment",
        severity=Severity.INFO,
        description="The pinned scope revision was recorded.",
        action="Review the scope history.",
    ),
    "assessment_completed": Rule(
        title="Assessment completed",
        category="assessment",
        severity=Severity.SUCCESS,
        description="The operator recorded a completed assessment.",
        action="Review the final report.",
    ),
    "assessment_cancelled": Rule(
        title="Assessment cancelled",
        category="assessment",
        severity=Severity.WARNING,
        description="The operator recorded a cancelled assessment.",
        action="Review assessment history.",
    ),
    "assessment_archived": Rule(
        title="Assessment archived",
        category="assessment",
        severity=Severity.INFO,
        description="The operator archived the assessment.",
        action="Review retained assessment history.",
    ),
    "evidence_denied": Rule(
        title="Evidence record rejected",
        category="evidence",
        severity=Severity.WARNING,
        description="The audit history recorded a rejected import record without a retained batch.",
        action="Review the assessment audit history.",
    ),
    "import_recorded": Rule(
        title="Evidence import recorded",
        category="evidence",
        severity=Severity.SUCCESS,
        description="The import transaction recorded a batch.",
        action="Review the retained batch.",
    ),
    "import_rejected": Rule(
        title="Import rejected every record",
        category="evidence",
        severity=Severity.ERROR,
        description="The batch recorded rejections without accepted or duplicate records.",
        action="Check the input and pinned scope before retrying.",
    ),
    "import_partial": Rule(
        title="Import has rejected records",
        category="evidence",
        severity=Severity.WARNING,
        description="The import batch contains one or more rejected records.",
        action="Review batch decisions.",
    ),
    "rejection_rate": Rule(
        title="Import rejection threshold reached",
        category="evidence",
        severity=Severity.WARNING,
        description="The rejected share of the batch reached the configured threshold.",
        action="Review batch decisions and input quality.",
    ),
    "duplicate_evidence": Rule(
        title="Duplicate evidence detected",
        category="evidence",
        severity=Severity.WARNING,
        description="Duplicate records reached the configured batch threshold.",
        action="Check the evidence source before retrying.",
    ),
    "invalid_evidence": Rule(
        title="Invalid evidence detected",
        category="evidence",
        severity=Severity.WARNING,
        description="Batch rejection counts include a recognized format or validation failure.",
        action="Review the import record format.",
    ),
    "approval_expiring": Rule(
        title="Approval expiration approaching",
        category="assessment",
        severity=Severity.WARNING,
        description="The recorded approval deadline falls within the configured warning window.",
        action="Review authorization before further imports.",
    ),
    "approval_expired": Rule(
        title="Approval expired",
        category="assessment",
        severity=Severity.WARNING,
        description="The pinned approval has passed its recorded deadline.",
        action="Review authorization with the assessment owner.",
    ),
    "audit_recorded": Rule(
        title="Assessment audit decision",
        category="assessment",
        severity=Severity.INFO,
        description="An assessment-bound audit record was retained.",
        action="Open the assessment audit history.",
    ),
    "evidence_audit": Rule(
        title="Evidence audit decision",
        category="evidence",
        severity=Severity.INFO,
        description="An import decision was retained in the assessment audit.",
        action="Review the related batch or assessment audit.",
    ),
    "evidence_provenance_missing": Rule(
        title="Import batch provenance unavailable",
        category="evidence",
        severity=Severity.WARNING,
        description="At least one retained accepted import audit record has no linked batch.",
        action="Review the audit history. Older imports may predate batch tracking.",
    ),
}
_LIFECYCLE_CODES = {"assessment_completed", "assessment_cancelled", "assessment_archived"}
_IMPORT_KINDS = {"hostname_import", "http_import", "port_import", "directory_import"}
_BATCH_KINDS = {"hostname", "http", "port", "directory"}


class MonitoringEvent(Rule):
    id: str
    rule_id: str
    event_type: EventType
    source: Source
    reference: str
    timestamp: str
    assessment_id: UUID | None
    revision: int | None
    batch_id: UUID | None = None
    status: Status = "new"
    timestamp_kind: Literal["recorded", "deadline"] = "recorded"
    operation: str | None = None
    outcome: str | None = None
    attempt_id: UUID | None = None
    provenance: Literal["assessment_store", "cli"] = "assessment_store"


class MonitoringPage(BaseModel):
    items: list[MonitoringEvent]
    total: int = 0
    page: int
    page_size: int
    counts: dict[str, int]
    limited: bool = False
    invalid_records: int = 0
    checked_at: str
    database_status: DatabaseStatus = "ready"
    refresh_seconds: int
    journal_status: Literal["disabled", "ready", "unavailable"] = "disabled"


def _event(
    rule_id: str,
    source: Source,
    reference: str,
    event_type: EventType,
    assessment: UUID,
    revision: int,
    timestamp: str,
    *,
    batch_id: UUID | None = None,
    status: Status = "new",
) -> MonitoringEvent:
    key_rule = "approval_deadline" if source == "approval" else rule_id
    key_ref = "missing_link" if rule_id == "evidence_provenance_missing" else reference
    return MonitoringEvent(
        **RULES[rule_id].model_dump(),
        id=f"{assessment}:{revision}:{source}:{key_ref}:{key_rule}:{event_type}",
        rule_id=rule_id,
        event_type=event_type,
        source=source,
        reference=reference,
        timestamp=timestamp,
        assessment_id=assessment,
        revision=revision,
        batch_id=batch_id,
        status=status,
        timestamp_kind="deadline" if source == "approval" else "recorded",
    )


def _audit_rule(kind: str, reason: str, allowed: int | None, batch: UUID | None) -> str:
    if kind == "assessment_lifecycle" and reason in _LIFECYCLE_CODES and allowed == 1:
        return reason
    if kind == "authorization" and reason == "assessment_acknowledged" and allowed == 1:
        return "assessment_opened"
    if kind == "scope_revision" and allowed == 1:
        return "scope_revised"
    if kind in _IMPORT_KINDS:
        if batch is None and allowed == 0:
            return "evidence_denied"
        if batch is None and allowed == 1:
            return "evidence_provenance_missing"
        return "evidence_audit"
    return "audit_recorded"


def _batch_counts(raw: str, kind: str, rejection_reasons: str) -> dict | None:
    try:
        counts = loads(raw)
        reasons = loads(rejection_reasons)
    except (TypeError, ValueError, RecursionError):
        return None
    if not isinstance(counts, dict) or not isinstance(reasons, dict):
        return None
    fields = (
        ("reachable", "unreachable", "failed", "rejected")
        if kind == "http"
        else (
            "accepted",
            "rejected",
            "duplicates",
        )
    )
    if any(type(counts.get(key)) is not int or not 0 <= counts[key] <= 100_000 for key in fields):
        return None
    if kind == "http":
        counts["accepted"] = sum(counts[key] for key in ("reachable", "unreachable", "failed"))
        counts["duplicates"] = 0
    return counts | {"rejection_reasons": reasons}


def _batch_rules(counts: dict, config: MonitoringSettings) -> list[str]:
    accepted, rejected, duplicates = (counts[key] for key in ("accepted", "rejected", "duplicates"))
    reasons = counts.get("rejection_reasons")
    result = ["import_recorded"]
    if rejected:
        if not accepted and not duplicates:
            result.append("import_rejected")
        else:
            result.append("import_partial")
        if rejected * 100 >= config.notification_rejection_percent * (
            accepted + rejected + duplicates
        ):
            result.append("rejection_rate")
        if isinstance(reasons, dict) and any(
            type(reasons.get(key)) is int and reasons[key] > 0 for key in _INVALID_REASONS
        ):
            result.append("invalid_evidence")
    if duplicates >= config.notification_duplicate_count:
        result.append("duplicate_evidence")
    return result


def _rows(
    conn: DashboardConnection,
    query: MonitoringQuery,
    source: Source,
    now: datetime,
    config: MonitoringSettings,
) -> list:
    params = []
    if source == "audit":
        linked = "audit_events" in conn.linked_tables and "import_batches" in conn.optional_tables
        link = "b.batch_id" if linked else "NULL"
        batch_join = (
            """LEFT JOIN import_batches b ON b.batch_id=e.import_batch_id
            AND b.assessment_id=a.assessment_id AND b.scope_revision=a.revision"""
            if linked
            else ""
        )
        sql = f"""SELECT a.assessment_id, a.revision, e.event_id AS reference, e.kind, e.reason,
                   e.allowed, e.occurred_at AS stamp, {link} AS batch
                   FROM audit_events e JOIN scope_assessments a
                     ON a.scope_id=e.scope_id AND a.revision=e.revision
                     AND (e.assessment_id=a.assessment_id OR
                     (e.assessment_id IS NULL AND e.kind='scope_revision' AND e.allowed=1))
                   {batch_join} WHERE e.event_id > 0"""
        stamp = "e.occurred_at"
    elif source == "batch":
        if "import_batches" not in conn.optional_tables:
            return []
        sql = """SELECT a.assessment_id, a.revision, b.batch_id AS reference, b.evidence_kind,
                   b.imported_at AS stamp,
                   CASE WHEN length(b.summary) <= 32768 THEN b.summary END AS summary,
                   CASE WHEN length(b.rejection_reasons) <= 32768
                     THEN b.rejection_reasons END AS rejection_reasons
                   FROM import_batches b JOIN scope_assessments a
                     ON a.assessment_id=b.assessment_id AND a.revision=b.scope_revision
                   WHERE 1=1"""
        stamp = "b.imported_at"
    else:
        lifecycle = (
            "LEFT JOIN assessment_lifecycle l ON l.assessment_id=a.assessment_id"
            if ("assessment_lifecycle" in conn.optional_tables)
            else ""
        )
        active = "AND l.assessment_id IS NULL" if lifecycle else ""
        sql = f"""SELECT a.assessment_id, a.revision, s.expires_at AS stamp, s.scope_id AS reference
                    FROM scope_assessments a JOIN scope_revisions s
                    ON s.scope_id=a.scope_id AND s.revision=a.revision {lifecycle}
                    WHERE s.acknowledged=1 AND s.approved_at <= ? AND s.expires_at <= ? {active}"""
        params.extend(
            (utc_text(now), utc_text(now + timedelta(days=config.notification_approval_days)))
        )
        stamp = "s.expires_at"
    if query.assessment is not None:
        sql += " AND a.assessment_id=?"
        params.append(str(query.assessment))
    if query.start is not None:
        sql += f" AND {stamp} >= ?"
        params.append(query.start.isoformat())
    if query.end is not None:
        sql += f" AND {stamp} < ?"
        params.append((query.end + timedelta(days=1)).isoformat())
    return conn.execute(
        sql + " ORDER BY stamp DESC, a.assessment_id, reference DESC LIMIT ?",
        [*params, SOURCE_LIMIT + 1],
    ).fetchall()


def _project(
    conn: DashboardConnection, query: MonitoringQuery, config: MonitoringSettings, now: datetime
) -> tuple[list[MonitoringEvent], bool, int]:
    if query.assessment is not None:
        DashboardRepository(conn).assessment(query.assessment)
    events = {}
    limited = False
    invalid = 0
    sources: tuple[Source, ...] = ("audit", "batch", "approval")
    for source in sources:
        if query.source is not None and query.source != source:
            continue
        rows = _rows(conn, query, source, now, config)
        limited |= len(rows) > SOURCE_LIMIT
        for row in rows[:SOURCE_LIMIT]:
            assessment = _safe_uuid(row["assessment_id"])
            stamp = _safe_timestamp(row["stamp"])
            revision = row["revision"]
            if assessment is None or stamp is None or type(revision) is not int or revision < 1:
                invalid += 1
                continue
            if source == "audit":
                batch = _safe_uuid(row["batch"])
                rule = _audit_rule(row["kind"], row["reason"], row["allowed"], batch)
                audit_rule = "evidence_audit" if rule == "evidence_provenance_missing" else rule
                kinds: list[tuple[str, EventType]] = [(audit_rule, "audit")]
                if rule not in {"audit_recorded", "evidence_audit"}:
                    kinds.append((rule, "notification"))
                reference = str(row["reference"])
            elif source == "batch":
                batch = _safe_uuid(row["reference"])
                counts = _batch_counts(
                    row["summary"], row["evidence_kind"], row["rejection_reasons"]
                )
                if batch is None or counts is None or row["evidence_kind"] not in _BATCH_KINDS:
                    invalid += 1
                    continue
                reference = str(batch)
                kinds = [("import_recorded", "operational")]
                kinds.extend((rule, "notification") for rule in _batch_rules(counts, config))
            else:
                scope = _safe_uuid(row["reference"])
                if scope is None:
                    invalid += 1
                    continue
                reference, batch = str(scope), None
                kinds = [
                    (
                        "approval_expired" if stamp <= utc_text(now) else "approval_expiring",
                        "notification",
                    )
                ]
            for rule, event_type in kinds:
                event = _event(
                    rule,
                    source,
                    reference,
                    event_type,
                    assessment,
                    revision,
                    stamp,
                    batch_id=batch,
                    status="expired" if rule == "approval_expired" else "new",
                )
                events.setdefault(event.id, event)
    return list(events.values()), limited, invalid


_CLI_SEVERITY = {
    "started": Severity.INFO,
    "succeeded": Severity.SUCCESS,
    "failed": Severity.ERROR,
    "rolled_back": Severity.WARNING,
    "replayed": Severity.INFO,
    "warning": Severity.WARNING,
}
_CLI_OUTCOME_LABEL = {
    "started": "started",
    "succeeded": "completed",
    "failed": "failed",
    "rolled_back": "rolled back",
    "replayed": "reused a retained batch",
    "warning": "warning",
}


def _journal_events(
    journal_path: Path,
    evidence_path: Path | None,
    query: MonitoringQuery,
    events: list[MonitoringEvent],
    conn: DashboardConnection | None,
) -> tuple[list[MonitoringEvent], bool]:
    journal = EventJournal(journal_path, evidence_path)
    binding = scope_key(evidence_path)
    with journal.connect() as history:
        start = query.start.isoformat() if query.start else None
        end = (query.end + timedelta(days=1)).isoformat() if query.end else None
        rows = (
            journal.rows(
                history,
                binding,
                query.assessment,
                start,
                end,
            )
            if query.source in (None, "cli")
            else []
        )
        audit = (
            journal.audit_rows(history, binding or "", query.assessment, start, end)
            if (query.source in (None, "cli") and query.view == "timeline")
            else []
        )
        identified = {
            str(identifier)
            for row in [*rows, *audit]
            if (identifier := _safe_uuid(row["assessment_id"]))
        }
        revisions = {}
        if conn is not None and identified:
            marks = ", ".join("?" for _ in identified)
            revisions = dict(
                conn.execute(
                    f"""SELECT assessment_id, revision FROM scope_assessments
                        WHERE assessment_id IN ({marks})""",
                    sorted(identified),
                ).fetchall()
            )
        known_batches = {event.batch_id for event in events if event.source == "batch"}
        for row in rows[:SOURCE_LIMIT]:
            stamp = _safe_timestamp(row["recorded_at"])
            attempt = _safe_uuid(row["attempt_id"])
            event_id = row["event_id"]
            assessment = _safe_uuid(row["assessment_id"])
            revision = revisions.get(str(assessment))
            operation, outcome = row["operation"], row["outcome"]
            if (
                stamp is None
                or attempt is None
                or operation not in OPERATIONS
                or outcome not in _CLI_SEVERITY
                or not isinstance(event_id, str)
                or len(event_id) != 64
                or any(char not in "0123456789abcdef" for char in event_id)
                or (
                    row["assessment_id"] is not None
                    and (revision is None or row["scope_key"] is None)
                )
            ):
                continue
            related = _safe_uuid(row["related_id"])
            batch = related if operation.startswith("import_") else None
            if outcome == "succeeded" and batch is not None and batch in known_batches:
                continue
            category, title = OPERATIONS[operation]
            events.append(
                MonitoringEvent(
                    id=f"cli:{event_id}",
                    rule_id=operation,
                    source="cli",
                    event_type="operational",
                    title=f"{title} {_CLI_OUTCOME_LABEL[outcome]}",
                    category=category,
                    severity=_CLI_SEVERITY[outcome],
                    description=SUMMARIES.get(
                        row["reason"], "The local CLI recorded this operation outcome."
                    ),
                    action="Review the local command outcome and related assessment evidence.",
                    reference=str(related or attempt),
                    timestamp=stamp,
                    assessment_id=assessment,
                    revision=revision,
                    batch_id=batch,
                    operation=operation,
                    outcome=outcome,
                    attempt_id=attempt,
                    provenance="cli",
                )
            )
        for row in audit[:SOURCE_LIMIT]:
            stamp = _safe_timestamp(row["recorded_at"])
            assessment = _safe_uuid(row["assessment_id"])
            revision = revisions.get(str(assessment))
            state, sequence = row["status"], row["sequence"]
            if (
                stamp is None
                or state not in {"reviewed", "resolved"}
                or (row["assessment_id"] is not None and revision is None)
            ):
                continue
            events.append(
                MonitoringEvent(
                    id=f"notify-audit:{sequence}",
                    rule_id="notification_lifecycle",
                    source="cli",
                    event_type="audit",
                    title=f"Notification {state}",
                    category="system",
                    severity=Severity.INFO,
                    description="An authorized local operator recorded a status change.",
                    action="Review the notification's current status.",
                    reference=str(sequence),
                    timestamp=stamp,
                    assessment_id=assessment,
                    revision=revision,
                    provenance="cli",
                    status=state,
                )
            )
        ids = [event.id for event in events if _notification(event)]
        states = journal.states(history, binding or "", ids)
    return [
        event.model_copy(update={"status": states[event.id]})
        if event.id in states and event.status != "expired"
        else event
        for event in events
    ], len(rows) > SOURCE_LIMIT or len(audit) > SOURCE_LIMIT


def _notification(event: MonitoringEvent) -> bool:
    return event.event_type == "notification" or (
        event.source == "cli" and event.outcome in {"failed", "warning", "rolled_back", "succeeded"}
    )


def read_monitoring(
    database: ReadOnlyDatabase,
    query: MonitoringQuery,
    config: MonitoringSettings,
    *,
    now: datetime | None = None,
    journal_path: Path | None = None,
    evidence_path: Path | None = None,
    notification_id: str | None = None,
    global_only: bool = False,
) -> MonitoringPage:
    now = now or datetime.now(UTC)
    counts = {key: 0 for key in ("total", "new", "warning", "error", "critical")}
    common = dict(
        page=query.page,
        page_size=query.page_size,
        checked_at=utc_text(now),
        refresh_seconds=config.notification_refresh_seconds,
        counts=counts,
    )
    journal_status = "disabled" if journal_path is None else "ready"
    database_status = "ready"
    events, limited, invalid = [], False, 0
    try:
        with database.connect(intelligence=True) as conn:
            events, limited, invalid = _project(conn, query, config, now)
            if journal_path is not None:
                try:
                    events, journal_limited = _journal_events(
                        journal_path, evidence_path, query, events, conn
                    )
                    limited |= journal_limited
                except (StorageError, OSError):
                    journal_status = "unavailable"
    except DatabaseUnavailable as exc:
        database_status = exc.state
        if journal_path is not None and query.assessment is None:
            try:
                events, limited = _journal_events(journal_path, evidence_path, query, [], None)
            except (StorageError, OSError):
                journal_status = "unavailable"
    search = query.q.casefold() if query.q else ""
    matches = [
        event
        for event in events
        if (query.view == "timeline" or _notification(event))
        and (notification_id is None or event.id == notification_id)
        and (not global_only or event.assessment_id is None)
        and (query.category is None or event.category == query.category)
        and (query.severity is None or event.severity == query.severity)
        and (query.status is None or (_notification(event) and event.status == query.status))
        and (
            not search
            or search
            in " ".join((event.title, event.description, event.reference, event.rule_id)).casefold()
        )
    ]
    matches.sort(
        key=lambda event: (event.timestamp, event.id, event.event_type),
        reverse=query.order == "newest",
    )
    counts["total"] = len(matches)
    for event in matches:
        if _notification(event) and event.status == "new":
            counts["new"] += 1
        if event.severity.value in {"warning", "error", "critical"}:
            counts[event.severity.value] += 1
    offset = (query.page - 1) * query.page_size
    return MonitoringPage(
        items=matches[offset : offset + query.page_size],
        total=len(matches),
        limited=limited,
        invalid_records=invalid,
        journal_status=journal_status,
        database_status=database_status,
        **common,
    )
