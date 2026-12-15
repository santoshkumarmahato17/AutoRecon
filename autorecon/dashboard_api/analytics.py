"""Assessment analytics over retained evidence and import decisions."""

from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import UTC, date, datetime, timedelta
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import BaseModel, Field, field_validator, model_validator

from autorecon.dashboard_api.assets import AssetQuery, _inventory
from autorecon.dashboard_api.database import DashboardConnection
from autorecon.dashboard_api.intelligence import (
    _DATASETS,
    _DUPLICATE_REASONS,
    _IMPORT_KINDS,
    _INVALID_REASONS,
    _PORT_STATES,
    Dataset,
    EvidenceKind,
    EvidenceQuery,
    EvidenceRow,
    _batch_link,
    _filter_revision,
    _lifecycle,
    _present,
    _safe_uuid,
    approved_domains,
    evidence_window,
    reported_day,
)
from autorecon.dashboard_api.repository import DashboardRepository
from autorecon.dashboard_api.schemas import (
    MAX_CALENDAR_DATES,
    AssessmentSummary,
    Page,
    PagingQuery,
    source_label,
)

_EVIDENCE_KEYS = {
    "hostname": "hostnames",
    "http": "http",
    "port": "ports",
    "directory": "directories",
}
_STATUS = ("2xx", "3xx", "4xx", "5xx", "unknown", "other")
_AGES = ("recent", "aging", "stale", "unknown")
_DECISIONS = ("accepted", "rejected", "duplicates", "invalid")
_SOURCES_LIMIT = 25
_ASSESSMENTS_LIMIT = 50
_SUPPORT_LIMIT = 8
_TREND_DAYS = 90
FreshnessCategory = Literal["recent", "aging", "stale", "unknown"]


class AnalyticsQuery(PagingQuery):
    start: date | None = None
    end: date | None = None
    recent_days: Annotated[int, Field(ge=1, le=3650)] = 30
    stale_days: Annotated[int, Field(ge=2, le=3650)] = 90

    @field_validator("start", "end", mode="before")
    @classmethod
    def calendar_date(cls, value: object) -> object:
        if isinstance(value, str) and (len(value) != 10 or value[4] != "-" or value[7] != "-"):
            raise ValueError("Expected an ISO calendar date.")
        if value is not None and not isinstance(value, str | date):
            raise ValueError("Expected an ISO calendar date.")
        return value

    @model_validator(mode="after")
    def bounded(self) -> Self:
        if self.recent_days >= self.stale_days:
            raise ValueError("Stale threshold must exceed recent threshold.")
        span = timedelta(days=_TREND_DAYS - 1)
        try:
            if self.start is not None and self.end is None:
                self.end = self.start + span
            if self.end is not None and self.start is None:
                self.start = self.end - span
        except OverflowError:
            raise ValueError("Date range exceeds supported dates.") from None
        if self.start and self.end and not 0 <= (self.end - self.start).days < MAX_CALENDAR_DATES:
            raise ValueError("Expected a range of at most 366 calendar dates.")
        if self.end == date.max:
            raise ValueError("End date exceeds supported dates.")
        return self


class AnalyticsScope(BaseModel):
    scope_id: UUID
    status: str
    approved_at: datetime
    expires_at: datetime
    domains: list[str]


class Distribution(BaseModel):
    categories: dict[str, int]
    sources: dict[str, int]
    validation: dict[str, int]
    assessments: dict[str, int]


class TrendDay(BaseModel):
    date: date
    evidence: int = 0
    assets: int = 0
    imports: int = 0
    imported_evidence: int = 0
    activity: int = 0
    accepted: int = 0
    rejected: int = 0
    duplicates: int = 0
    rejection_rate: float | None = None
    duplicate_rate: float | None = None
    http_status: dict[str, int] = Field(default_factory=dict)
    port_states: dict[str, int] = Field(default_factory=dict)
    freshness: dict[str, int] = Field(default_factory=dict)


class FreshnessItem(BaseModel):
    id: str
    kind: str
    asset: str | None
    hostname: str
    source: str | None
    batch_id: UUID | None
    recorded_at: str | None
    age_days: int | None
    category: FreshnessCategory


class Freshness(Page[FreshnessItem]):
    recent_days: int
    stale_days: int
    counts: dict[str, int]


class EvidenceReference(BaseModel):
    id: str
    kind: EvidenceKind
    hostname: str
    source: str | None
    batch_id: UUID | None


class Finding(BaseModel):
    id: str
    rule: str
    title: str
    description: str
    priority: Literal["review", "information"]
    metric: int | float
    assessment_id: UUID
    records: list[str]
    evidence: list[EvidenceReference]
    sources: list[str]
    action: str
    generated_at: datetime
    count_basis: Literal["window", "exact"]


class Limits(BaseModel):
    asset_window: int
    asset_truncated: bool
    quality_window: int
    quality_truncated: bool
    assessment_distribution_truncated: bool
    trends_truncated: bool
    batch_history_available: bool


class AnalyticsReport(BaseModel):
    assessment_id: UUID
    revision: int
    scope: AnalyticsScope
    generated_at: datetime
    start: date | None
    end: date | None
    counts: dict[str, int]
    assessments: dict[str, int]
    distribution: Distribution
    http_status: dict[str, int]
    port_states: dict[str, int]
    directory_status: dict[str, int]
    trends: list[TrendDay]
    freshness: Freshness
    issues: list[Finding]
    insights: list[Finding]
    limits: Limits


def _range(day: str, start: date | None, end: date | None) -> tuple[str, list[str]]:
    if start is None or end is None:
        return "", []
    return f" AND ({day}) BETWEEN ? AND ?", [start.isoformat(), end.isoformat()]


def _status(kind: str, dataset: Dataset) -> str:
    if kind == "hostname":
        return "'unknown'"
    if kind == "port":
        return (
            "CASE WHEN e.state IN ('open','closed','filtered','unknown') THEN e.state "
            "WHEN e.state IS NULL THEN 'unknown' ELSE 'other' END"
        )
    field = f"e.{dataset.status}"
    buckets = " ".join(
        f"WHEN {field} BETWEEN {digit * 100} AND {digit * 100 + 99} THEN '{digit}xx'"
        for digit in (2, 3, 4, 5)
    )
    return f"CASE WHEN {field} IS NULL THEN 'unknown' {buckets} ELSE 'other' END"


def _observations(
    conn: DashboardConnection,
    assessment: AssessmentSummary | None,
    start: date | None,
    end: date | None,
) -> tuple[str, list]:
    day = reported_day("e.observed_at")
    dates, date_params = _range(day, start, end)
    parts = []
    bindings = []
    for kind, dataset in _DATASETS.items():
        if not _present(conn, dataset):
            continue
        if assessment is None:
            revision = " AND a.revision=e.scope_revision" if dataset.revision_bound else ""
            relation = f"JOIN scope_assessments a ON a.assessment_id=e.assessment_id{revision}"
            scope, params = "1=1", []
        else:
            relation = ""
            scope, params = _filter_revision(assessment, dataset)
        parts.append(
            f"SELECT '{kind}' AS kind, e.assessment_id, e.{dataset.host} AS host, "
            f"CASE WHEN length(e.source)<=64 THEN e.source END AS source, {day} AS day, "
            f"{_status(kind, dataset)} AS bucket FROM {dataset.table} e {relation} "
            f"WHERE {scope}{dates}"
        )
        bindings.extend([*params, *date_params])
    return " UNION ALL ".join(parts), bindings


def _decisions(
    conn: DashboardConnection,
    assessment: AssessmentSummary,
    start: date | None,
    end: date | None,
) -> tuple[str, list]:
    day = reported_day("e.occurred_at")
    dates, params = _range(day, start, end)
    imports = ",".join("?" for _ in _IMPORT_KINDS)
    duplicates = ",".join("?" for _ in _DUPLICATE_REASONS)
    invalid = ",".join("?" for _ in _INVALID_REASONS)
    join, batch, join_parameters = _batch_link(conn, "audit_events", assessment.revision)
    sql = (
        f"SELECT event_id, {day} AS day, "
        f"CASE WHEN reason IN ({duplicates}) THEN 'duplicates' "
        "WHEN allowed=1 THEN 'accepted' WHEN allowed=0 THEN 'rejected' END AS outcome, "
        f"allowed=0 AND reason IN ({invalid}) AS invalid, "
        f"allowed=0 AND reason='missing_field' AS missing, {batch} AS batch_id "
        f"FROM audit_events e {join} WHERE e.assessment_id=? AND e.scope_id=? AND e.revision=? "
        f"AND kind IN ({imports}){dates}"
    )
    return sql, [
        *_DUPLICATE_REASONS,
        *_INVALID_REASONS,
        *join_parameters,
        str(assessment.assessment_id),
        str(assessment.scope_id),
        assessment.revision,
        *_IMPORT_KINDS,
        *params,
    ]


def _batches(
    conn: DashboardConnection, assessment: AssessmentSummary, start: date | None, end: date | None
) -> tuple[str, list]:
    if "import_batches" not in conn.optional_tables:
        return "SELECT NULL AS batch_id,NULL AS day,0 AS incomplete WHERE 0", []
    day = reported_day("imported_at")
    dates, params = _range(day, start, end)
    return (
        f"SELECT batch_id,{day} AS day, CASE "
        "WHEN length(summary)<=8192 AND json_valid(summary) THEN CASE "
        "WHEN evidence_kind='hostname' "
        "THEN coalesce(json_type(summary,'$.discovered')!='integer',1) "
        "ELSE coalesce(json_type(summary,'$.received')!='integer',1) END "
        "ELSE 1 END AS incomplete FROM import_batches "
        f"WHERE assessment_id=? AND scope_revision=?{dates}",
        [str(assessment.assessment_id), assessment.revision, *params],
    )


def _age(
    day: date | None, today: date, query: AnalyticsQuery
) -> tuple[FreshnessCategory, int | None]:
    if day is None or day > today:
        return "unknown", None
    days = (today - day).days
    if days >= query.stale_days:
        return "stale", days
    if days >= query.recent_days:
        return "aging", days
    return "recent", days


def _parsed_day(value: str | None) -> date | None:
    if value:
        try:
            return date.fromisoformat(value[:10])
        except ValueError:
            pass
    return None


def _age_sql(today: date, query: AnalyticsQuery) -> tuple[str, list[str]]:
    return (
        "CASE WHEN day IS NULL OR day>? THEN 'unknown' WHEN day<=? THEN 'stale' "
        "WHEN day<=? THEN 'aging' ELSE 'recent' END",
        [
            today.isoformat(),
            (today - timedelta(days=query.stale_days)).isoformat(),
            (today - timedelta(days=query.recent_days)).isoformat(),
        ],
    )


def _evidence_query(query: AnalyticsQuery) -> EvidenceQuery:
    return EvidenceQuery(
        start=query.start.isoformat() if query.start else None,
        end=query.end.isoformat() if query.end else None,
        page=query.page,
        page_size=query.page_size,
    )


def _freshness_item(row: EvidenceRow, today: date, query: AnalyticsQuery) -> FreshnessItem:
    category, days = _age(_parsed_day(row.timestamp), today, query)
    value = row.hostname or None
    if row.kind == "http":
        value = row.origin
    if row.kind == "port" and value and row.port:
        value = f"{value} / {row.port} TCP"
    if row.kind == "directory":
        value = (
            row.origin + row.normalized
            if row.origin and (row.normalized or "").startswith("/")
            else None
        )
    return FreshnessItem(
        id=row.id,
        kind=row.kind,
        asset=value,
        hostname=row.hostname,
        source=row.source,
        batch_id=row.batch_id,
        recorded_at=row.timestamp,
        age_days=days,
        category=category,
    )


def _assessment_distribution(
    conn: DashboardConnection,
    query: AnalyticsQuery,
) -> tuple[dict[str, int], bool]:
    sql, params = _observations(conn, None, query.start, query.end)
    rows = conn.execute(
        f"SELECT assessment_id, COUNT(*) AS amount FROM ({sql}) GROUP BY assessment_id "
        "ORDER BY amount DESC,assessment_id LIMIT ?",
        [*params, _ASSESSMENTS_LIMIT + 1],
    ).fetchall()
    return {
        str(id_): row["amount"]
        for row in rows[:_ASSESSMENTS_LIMIT]
        if (id_ := _safe_uuid(row["assessment_id"])) is not None
    }, len(rows) > _ASSESSMENTS_LIMIT


def _trends(
    conn: DashboardConnection,
    assessment: AssessmentSummary,
    query: AnalyticsQuery,
    today: date,
    observations: tuple[str, list],
    decisions: tuple[str, list],
    batches: tuple[str, list],
) -> tuple[list[TrendDay], bool]:
    audit_day = reported_day("occurred_at")
    audit_context = [str(assessment.assessment_id), str(assessment.scope_id), assessment.revision]
    audit = (
        f"SELECT {audit_day} AS day FROM audit_events "
        "WHERE assessment_id=? AND scope_id=? AND revision=?"
    )
    start, end = query.start, query.end
    truncated = False
    if start is None or end is None:
        parts = [observations, (audit, audit_context), batches]
        bounds = [
            conn.execute(
                f"SELECT MIN(day),MAX(day) FROM ({sql}) WHERE day<=?",
                [*params, today.isoformat()],
            ).fetchone()
            for sql, params in parts
        ]
        first = min(
            (day for row in bounds if (day := _parsed_day(row[0])) is not None), default=None
        )
        end = max((day for row in bounds if (day := _parsed_day(row[1])) is not None), default=None)
        if first is None or end is None:
            return [], False
        start = date.fromordinal(max(first.toordinal(), end.toordinal() - _TREND_DAYS + 1))
        truncated = first < start
    timeline: dict[date, TrendDay] = {}

    def at(day: str) -> TrendDay:
        value = date.fromisoformat(day)
        return timeline.setdefault(value, TrendDay(date=value))

    iso = [start.isoformat(), end.isoformat()]
    sql, params = observations
    rows = conn.execute(
        f"SELECT day,kind,bucket,COUNT(*) AS amount FROM ({sql}) WHERE day BETWEEN ? AND ? "
        "GROUP BY day,kind,bucket",
        [*params, *iso],
    )
    for row in rows:
        point = at(row["day"])
        amount = row["amount"]
        point.evidence += amount
        status = {"http": point.http_status, "port": point.port_states}.get(row["kind"])
        if status is not None:
            status[row["bucket"]] = amount
        category, _ = _age(point.date, today, query)
        point.freshness[category] = point.freshness.get(category, 0) + amount
    for day, amount in conn.execute(
        f"SELECT day,COUNT(DISTINCT host) FROM ({sql}) WHERE day BETWEEN ? AND ? GROUP BY day",
        [*params, *iso],
    ):
        at(day).assets = amount
    sql, params = decisions
    for day, outcome, amount in conn.execute(
        f"SELECT day,outcome,COUNT(*) FROM ({sql}) WHERE day BETWEEN ? AND ? GROUP BY day,outcome",
        [*params, *iso],
    ):
        if outcome in {"accepted", "rejected", "duplicates"}:
            setattr(at(day), outcome, amount)
    for point in timeline.values():
        point.imported_evidence = point.accepted
        denominator = point.accepted + point.rejected + point.duplicates
        if denominator:
            point.rejection_rate = point.rejected / denominator
            point.duplicate_rate = point.duplicates / denominator
    sql, params = batches
    for day, amount in conn.execute(
        f"SELECT day,COUNT(*) FROM ({sql}) WHERE day BETWEEN ? AND ? GROUP BY day",
        [*params, *iso],
    ):
        at(day).imports = amount
    for day, amount in conn.execute(
        f"SELECT day,COUNT(*) FROM ({audit}) WHERE day BETWEEN ? AND ? GROUP BY day",
        [*audit_context, *iso],
    ):
        at(day).activity = amount
    return [timeline[day] for day in sorted(timeline)], truncated


def _finding(
    assessment_id: UUID,
    now: datetime,
    rule: str,
    title: str,
    description: str,
    action: str,
    metric: int | float,
    *,
    rows: Iterable[EvidenceRow] = (),
    references: Iterable[str] = (),
    basis: Literal["window", "exact"] = "window",
    priority: Literal["review", "information"] = "review",
) -> Finding:
    samples = list(rows)[:_SUPPORT_LIMIT]
    records = list(dict.fromkeys([*references, *(row.id for row in samples)]))[:_SUPPORT_LIMIT]
    selected = set(records)
    return Finding(
        id=f"{assessment_id}:{rule}",
        rule=rule,
        title=title,
        description=description,
        metric=metric,
        action=action,
        assessment_id=assessment_id,
        generated_at=now,
        sources=sorted({row.source for row in samples if row.source}),
        records=records,
        evidence=[
            EvidenceReference(
                id=row.id,
                kind=row.kind,
                hostname=row.hostname,
                source=row.source,
                batch_id=row.batch_id,
            )
            for row in {row.id: row for row in samples}.values()
            if row.id in selected
        ],
        count_basis=basis,
        priority=priority,
    )


def _decision_refs(
    conn: DashboardConnection, decisions: tuple[str, list], condition: str
) -> list[str]:
    sql, params = decisions
    events = conn.execute(
        f"SELECT event_id FROM ({sql}) WHERE {condition} ORDER BY event_id DESC LIMIT ?",
        [*params, _SUPPORT_LIMIT],
    )
    return [f"audit:{event[0]}" for event in events]


def _quality_rules(
    conn: DashboardConnection,
    assessment_id: UUID,
    now: datetime,
    evidence: list[EvidenceRow],
    decisions: tuple[str, list],
    batches: tuple[str, list],
    counts: dict[str, int],
    *,
    batch_history: bool,
) -> list[Finding]:
    findings = []
    sql, params = decisions
    for rule, condition, title, description, action, number in (
        (
            "duplicate_decisions",
            "outcome='duplicates'",
            "Duplicate import decisions",
            "The importer identified repeated input records.",
            "Review the retained decisions before importing again.",
            counts["duplicates"],
        ),
        (
            "invalid_evidence",
            "invalid=1",
            "Invalid import input",
            "The importer recorded rejected evidence that failed validation.",
            "Review the recorded validation decisions and correct the input.",
            counts["invalid"],
        ),
        (
            "missing_fields",
            "missing=1",
            "Required fields missing",
            "The importer recorded missing-field decisions.",
            "Complete the required fields in the source records before retrying.",
            None,
        ),
    ):
        metric = (
            number
            if number is not None
            else conn.execute(
                f"SELECT COUNT(*) FROM ({sql}) WHERE {condition}",
                params,
            ).fetchone()[0]
        )
        if metric:
            findings.append(
                _finding(
                    assessment_id,
                    now,
                    rule,
                    title,
                    description,
                    action,
                    metric,
                    references=_decision_refs(conn, decisions, condition),
                    basis="exact",
                )
            )
    invalid_batches = conn.execute(
        f"SELECT COUNT(DISTINCT batch_id) FROM ({sql}) WHERE invalid=1",
        params,
    ).fetchone()[0]
    if invalid_batches:
        batch_refs = conn.execute(
            f"SELECT batch_id, COUNT(*) AS amount FROM ({sql}) WHERE invalid=1 "
            "AND batch_id IS NOT NULL GROUP BY batch_id ORDER BY amount DESC,batch_id LIMIT ?",
            [*params, _SUPPORT_LIMIT],
        )
        findings.append(
            _finding(
                assessment_id,
                now,
                "batch_validation_failures",
                "Batches with validation failures",
                "Retained import decisions link these batches to one or more invalid records.",
                "Review the corresponding batch validation decisions and source fields.",
                invalid_batches,
                references=(f"batch:{id_}" for row in batch_refs if (id_ := _safe_uuid(row[0]))),
                basis="exact",
            )
        )
    sql, params = batches
    incomplete = conn.execute(
        f"SELECT COUNT(*) FROM ({sql}) WHERE incomplete=1", params
    ).fetchone()[0]
    if incomplete:
        records = conn.execute(
            f"SELECT batch_id FROM ({sql}) WHERE incomplete=1 ORDER BY day DESC,batch_id LIMIT ?",
            [*params, _SUPPORT_LIMIT],
        )
        findings.append(
            _finding(
                assessment_id,
                now,
                "incomplete_batches",
                "Batch results unavailable",
                "Retained batches lack a recognized committed summary.",
                "Review import history and the associated source records.",
                incomplete,
                references=(f"batch:{id_}" for row in records if (id_ := _safe_uuid(row[0]))),
                basis="exact",
            )
        )
    unknown = []
    timestamps = []
    provenance = []
    unresolved = []
    normalization = []
    identities: dict[tuple, dict[tuple, list[EvidenceRow]]] = defaultdict(lambda: defaultdict(list))
    for row in evidence:
        if (row.kind == "port" and row.state in {None, "unknown", "other"}) or (
            row.kind in {"http", "directory"} and row.status is None
        ):
            unknown.append(row)
        stamp = _parsed_day(row.timestamp)
        if stamp is None or stamp > now.date():
            timestamps.append(row)
        if not row.source or (batch_history and row.batch_id is None):
            provenance.append(row)
        if not row.hostname:
            unresolved.append(row)
        if row.hostname and (
            (row.kind == "hostname" and row.original is None)
            or (row.kind in {"directory", "http"} and row.origin is None)
            or (row.kind == "port" and row.port is None)
        ):
            normalization.append(row)
        if row.timestamp and _can_match_identity(row):
            identity = (row.kind, row.hostname, row.origin, row.port, row.normalized, row.timestamp)
            identities[identity][(row.state, row.status)].append(row)
    conflicts = []
    repeated = []
    for group in identities.values():
        comparable = [
            rows
            for (state, status), rows in group.items()
            if status is not None or state not in {None, "unknown", "other"}
        ]
        if len(comparable) > 1:
            conflicts.extend(row for rows in comparable for row in rows)
        for matching_rows in group.values():
            source_counts = Counter(row.source for row in matching_rows)
            repeated.extend(row for row in matching_rows if source_counts[row.source] > 1)
    for rule, title, description, action, rows in (
        (
            "unknown_states",
            "Missing or unknown reported states",
            "The evidence does not report a recognized state or response status.",
            "Review the source and whether a status was expected.",
            unknown,
        ),
        (
            "unusual_timestamps",
            "Unusable observation timestamps",
            "Reported times are missing, unreadable, or in a future UTC day.",
            "Check source timestamp fields and clock settings.",
            timestamps,
        ),
        (
            "missing_provenance",
            "Provenance unavailable",
            "The retained row has no usable source label or tracked batch link.",
            "Check whether provenance can be recovered from import history.",
            provenance,
        ),
        (
            "unresolved_assets",
            "Asset identity unavailable",
            "The projected observation has no canonical host identity.",
            "Review the source value and its validation metadata.",
            unresolved,
        ),
        (
            "normalization_inconsistent",
            "Normalized identity could not be reconciled",
            "Expected original and normalized identity fields could not be safely related.",
            "Review the original evidence and its normalized identity.",
            normalization,
        ),
        (
            "conflicting_values",
            "Conflicting reported values",
            "The same normalized resource and timestamp have different states or statuses.",
            "Compare the supporting observations, sources and collection method.",
            conflicts,
        ),
        (
            "repeated_values",
            "Repeated projected observations",
            "Multiple rows share a projected identity, timestamp, source and reported value.",
            "Review the supporting records before treating them as independent observations.",
            repeated,
        ),
    ):
        if rows:
            findings.append(
                _finding(assessment_id, now, rule, title, description, action, len(rows), rows=rows)
            )
    return findings


def _can_match_identity(row: EvidenceRow) -> bool:
    if not row.hostname:
        return False
    if row.kind == "http":
        return row.origin is not None
    if row.kind == "port":
        return row.port is not None
    if row.kind == "directory":
        return row.origin is not None and (row.normalized or "").startswith("/")
    return False


def _insight_rules(
    conn: DashboardConnection,
    assignment: UUID,
    now: datetime,
    counts: dict[str, int],
    categories: dict[str, int],
    ages: dict[str, int],
    sample: list[EvidenceRow],
    issues: list[Finding],
    query: AnalyticsQuery,
    decisions_query: tuple[str, list],
) -> list[Finding]:
    insights = []
    by_rule = {item.rule: item for item in issues}
    decisions = sum(counts[key] for key in ("accepted", "rejected", "duplicates"))
    rejection_rate = counts["rejected"] / decisions if decisions else 0
    if rejection_rate >= 0.2:
        insights.append(
            _finding(
                assignment,
                now,
                "high_rejection_rate",
                "High recorded rejection rate",
                f"{counts['rejected']} of {decisions} retained import decisions were rejections.",
                "Inspect validation decisions and check the selected assessment scope.",
                rejection_rate,
                references=_decision_refs(conn, decisions_query, "outcome='rejected'"),
                basis="exact",
            )
        )
    if counts["duplicates"] >= 10:
        insights.append(
            _finding(
                assignment,
                now,
                "many_duplicates",
                "Repeated input across imports",
                "At least ten retained import decisions identified duplicate input.",
                "Check for overlapping input files and unchanged batch retries.",
                counts["duplicates"],
                references=by_rule["duplicate_decisions"].records,
                basis="exact",
            )
        )
    missing = [kind for kind, amount in categories.items() if amount == 0]
    if missing:
        insights.append(
            _finding(
                assignment,
                now,
                "missing_evidence_categories",
                "Evidence coverage gaps",
                "No retained observations in the selected range for: " + ", ".join(missing) + ".",
                "Check the assessment plan and retained import history for those categories.",
                len(missing),
                basis="exact",
                priority="information",
            )
        )
    if ages["stale"]:
        examples = [
            row
            for row in sample
            if _age(_parsed_day(row.timestamp), now.date(), query)[0] == "stale"
        ]
        insights.append(
            _finding(
                assignment,
                now,
                "stale_evidence",
                "Stale reported evidence",
                f"Reported observations are at least {query.stale_days} UTC calendar days old.",
                "Review collection dates before relying on this evidence for a current assessment.",
                ages["stale"],
                rows=examples,
                basis="exact",
            )
        )
    for rule, name in (
        ("conflicting_values", "Reconcile conflicting observations"),
        ("incomplete_batches", "Review retained batch history"),
        ("batch_validation_failures", "Review batch validation failures"),
        ("invalid_evidence", "Review rejected invalid inputs"),
    ):
        if issue := by_rule.get(rule):
            insights.append(
                issue.model_copy(
                    update={
                        "id": f"{assignment}:review_{rule}",
                        "rule": f"review_{rule}",
                        "title": name,
                    }
                )
            )
    return insights


def analytics_report(
    conn: DashboardConnection,
    assessment_id: UUID,
    query: AnalyticsQuery,
    *,
    now: datetime | None = None,
) -> AnalyticsReport:
    now = (now or datetime.now(UTC)).astimezone(UTC)
    assessment = DashboardRepository(conn).assessment(assessment_id)
    observations = _observations(conn, assessment, query.start, query.end)
    decisions = _decisions(conn, assessment, query.start, query.end)
    batches = _batches(conn, assessment, query.start, query.end)
    age_case, age_params = _age_sql(now.date(), query)
    sql, params = observations
    counts = dict.fromkeys((*_EVIDENCE_KEYS.values(), "assets", "batches", *_DECISIONS), 0)
    categories = dict.fromkeys(_EVIDENCE_KEYS, 0)
    ages = dict.fromkeys(_AGES, 0)
    http = dict.fromkeys(_STATUS, 0)
    ports = dict.fromkeys((*_PORT_STATES, "other"), 0)
    directories = dict.fromkeys(_STATUS, 0)
    status = {"http": http, "port": ports, "directory": directories}
    for kind, bucket, age, amount in conn.execute(
        f"SELECT kind,bucket,{age_case} AS freshness,COUNT(*) FROM ({sql}) "
        "GROUP BY kind,bucket,freshness",
        [*age_params, *params],
    ):
        categories[kind] += amount
        counts[_EVIDENCE_KEYS[kind]] += amount
        ages[age] += amount
        if kind in status:
            status[kind][bucket] += amount
    if query.start is not None:
        counts["hostnames"] = conn.execute(
            f"SELECT COUNT(DISTINCT host) FROM ({sql}) WHERE kind='hostname'",
            params,
        ).fetchone()[0]
    else:
        counts["hostnames"] = conn.execute(
            "SELECT COUNT(*) FROM hostname_findings WHERE assessment_id=?",
            (str(assessment_id),),
        ).fetchone()[0]
    sources: Counter[str] = Counter()
    for value, amount in conn.execute(
        f"SELECT source,COUNT(*) AS amount FROM ({sql}) GROUP BY source "
        "ORDER BY amount DESC,source LIMIT ?",
        [*params, _SOURCES_LIMIT],
    ):
        sources[source_label(value) or "Unrecorded source"] += amount
    if (other := sum(categories.values()) - sum(sources.values())) > 0:
        sources["Other sources"] = other
    for outcome, amount, invalid in conn.execute(
        f"SELECT outcome,COUNT(*),COALESCE(SUM(invalid),0) FROM ({decisions[0]}) GROUP BY outcome",
        decisions[1],
    ):
        if outcome in counts:
            counts[outcome] = amount
        counts["invalid"] += invalid
    counts["batches"] = conn.execute(f"SELECT COUNT(*) FROM ({batches[0]})", batches[1]).fetchone()[
        0
    ]
    by_assessment, assessment_truncated = _assessment_distribution(conn, query)
    trends, trends_truncated = _trends(
        conn, assessment, query, now.date(), observations, decisions, batches
    )
    evidence_query = _evidence_query(query)
    page, total = evidence_window(conn, assessment, evidence_query, query.page_size, utc_dates=True)
    inventory = _inventory(
        conn,
        assessment,
        AssetQuery(
            start=evidence_query.start.isoformat() if evidence_query.start else None,
            end=evidence_query.end.isoformat() if evidence_query.end else None,
        ),
        utc_dates=True,
    )
    counts["assets"] = len(inventory.nodes)
    batch_history = "import_batches" in conn.optional_tables
    issues = _quality_rules(
        conn,
        assessment_id,
        now,
        inventory.evidence,
        decisions,
        batches,
        counts,
        batch_history=batch_history,
    )
    domains, _ = approved_domains(conn, assessment)
    return AnalyticsReport(
        assessment_id=assessment_id,
        revision=assessment.revision,
        generated_at=now,
        scope=AnalyticsScope(
            scope_id=assessment.scope_id,
            status=assessment.scope_status,
            approved_at=assessment.approved_at,
            expires_at=assessment.expires_at,
            domains=[domain.name for domain in domains],
        ),
        start=query.start,
        end=query.end,
        counts=counts,
        assessments=_lifecycle(conn, assessment)[1],
        distribution=Distribution(
            categories=categories,
            sources=dict(sources),
            validation={key: counts[key] for key in ("accepted", "rejected", "duplicates")},
            assessments=by_assessment,
        ),
        http_status=http,
        port_states=ports,
        directory_status=directories,
        trends=trends,
        freshness=Freshness(
            items=[_freshness_item(row, now.date(), query) for row in page],
            page=query.page,
            page_size=query.page_size,
            total=total,
            counts=ages,
            recent_days=query.recent_days,
            stale_days=query.stale_days,
        ),
        issues=issues,
        insights=_insight_rules(
            conn,
            assessment_id,
            now,
            counts,
            categories,
            ages,
            inventory.evidence,
            issues,
            query,
            decisions,
        ),
        limits=Limits(
            asset_window=inventory.scope.evidence_window_size,
            asset_truncated=inventory.scope.truncated,
            quality_window=inventory.scope.evidence_window_size,
            quality_truncated=inventory.scope.evidence_total > inventory.scope.evidence_reviewed,
            assessment_distribution_truncated=assessment_truncated,
            trends_truncated=trends_truncated,
            batch_history_available=batch_history,
        ),
    )
