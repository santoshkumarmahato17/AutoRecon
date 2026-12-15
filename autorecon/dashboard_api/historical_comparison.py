"""Compare retained evidence under two independently pinned assessment scopes."""

from dataclasses import dataclass, field
from datetime import date
from hashlib import sha256
from json import dumps
from typing import Annotated, Literal, Self, get_args
from uuid import UUID

from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator

from autorecon.core.scope import ScopeRules
from autorecon.dashboard_api.assets import AssetQuery, Inventory, _inventory
from autorecon.dashboard_api.database import DashboardConnection
from autorecon.dashboard_api.errors import DashboardError
from autorecon.dashboard_api.intelligence import (
    _DATASETS,
    _DUPLICATE_REASONS,
    _IMPORT_KINDS,
    _INVALID_REASONS,
    EvidenceQuery,
    EvidenceRow,
    _filter_revision,
    _present,
    _safe_timestamp,
    _safe_uuid,
    reported_day,
)
from autorecon.dashboard_api.repository import DashboardRepository
from autorecon.dashboard_api.schemas import (
    MAX_CALENDAR_DATES,
    AssessmentSummary,
    PagingQuery,
    source_label,
)

ComparisonCategory = Literal["observations", "assets", "relationships"]
Compatibility = Literal["same_revision", "equivalent_rules", "different_rules", "unavailable"]
ComparisonStatus = Literal[
    "newly_observed",
    "present_in_both",
    "changed",
    "not_present_in_comparison",
    "unable_to_determine",
]
SOURCE_LIMIT = 20
BATCH_LIMIT = 8
_EVIDENCE_COUNTS = {
    "hostname": "hostnames",
    "http": "http",
    "port": "ports",
    "directory": "directories",
}


class ComparisonQuery(PagingQuery):
    comparison: UUID
    category: ComparisonCategory = "observations"
    start: date | None = None
    end: date | None = None
    page_size: Annotated[int, Field(ge=1, le=50)] = 25

    @field_validator("start", "end", mode="before")
    @classmethod
    def valid_day(cls, value: object) -> object:
        return EvidenceQuery.valid_day(value)

    @model_validator(mode="after")
    def valid_range(self) -> Self:
        if self.start and self.end and not 0 <= (self.end - self.start).days < MAX_CALENDAR_DATES:
            raise ValueError("Expected a range of at most 366 calendar dates.")
        if self.end == date.max:
            raise ValueError("End date exceeds the supported range.")
        return self


class SourceCount(BaseModel):
    source: str
    count: int


class ComparisonBatch(BaseModel):
    batch_id: UUID
    evidence_kind: str
    imported_at: str


class ComparisonSide(BaseModel):
    assessment_id: UUID
    scope_id: UUID
    revision: int
    evidence_reviewed: int
    evidence_total: int
    truncated: bool
    counts: dict[str, int]
    quality: dict[str, int]
    sources: list[SourceCount]
    sources_limited: bool
    batch_provenance_available: bool
    recent_batches: list[ComparisonBatch]
    first_recorded_at: str | None
    latest_recorded_at: str | None


class ComparisonItem(BaseModel):
    id: str
    kind: str
    label: str
    status: ComparisonStatus
    baseline: EvidenceRow | None
    comparison: EvidenceRow | None


class ComparisonReport(BaseModel):
    baseline: ComparisonSide
    comparison: ComparisonSide
    compatibility: Compatibility
    category: ComparisonCategory
    start: date | None
    end: date | None
    page: int
    page_size: int
    total: int
    statuses: dict[ComparisonStatus, int]
    items: list[ComparisonItem]


@dataclass
class _Entry:
    kind: str
    label: str
    evidence: EvidenceRow | None
    fingerprints: dict[str, EvidenceRow] = field(default_factory=dict)
    matchable: bool = True


def _fingerprint(parts: tuple[object, ...]) -> str:
    return sha256(dumps(parts, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()


def _observation_key(row: EvidenceRow) -> tuple[str, str] | None:
    if not row.hostname:
        return None
    match row.kind:
        case "hostname":
            return row.kind, row.hostname
        case "http" if row.origin:
            return row.kind, row.origin
        case "port" if row.port is not None:
            return row.kind, f"{row.hostname} / {row.port} TCP"
        case "directory" if row.origin and row.normalized and row.normalized.startswith("/"):
            return row.kind, row.origin + row.normalized
    return None


def _reported_values(row: EvidenceRow, *, include_source: bool = False) -> str:
    identity = _observation_key(row)
    if identity is None:
        identity = row.kind, "unresolved"
    return _fingerprint((*identity, row.status, row.state, row.source if include_source else None))


def _observation_entries(inventory: Inventory) -> dict[str, _Entry]:
    result: dict[str, _Entry] = {}
    for row in inventory.evidence:
        key = _observation_key(row)
        if key is None:
            identifier = _fingerprint((row.kind, str(inventory.scope.assessment_id), row.id))
            result[identifier] = _Entry(row.kind, "Unresolved observation", row, matchable=False)
            continue
        identifier = _fingerprint(key)
        entry = result.setdefault(identifier, _Entry(*key, row))
        entry.fingerprints.setdefault(_reported_values(row), row)
    return result


def _asset_entries(inventory: Inventory) -> dict[str, _Entry]:
    return {
        identifier: _Entry(
            node.type,
            node.value,
            next(iter(node.records.values()), None),
            {_reported_values(row): row for row in node.records.values()},
        )
        for identifier, node in inventory.nodes.items()
    }


def _relationship_entries(inventory: Inventory) -> dict[str, _Entry]:
    result: dict[str, _Entry] = {}
    for (source, target, kind), records in inventory.edges.items():
        row = next(iter(records.values()))
        destination = inventory.nodes.get(target)
        if kind == "url_http":
            key = _observation_key(row)
            if key is None:
                continue
            target = _fingerprint(key)
            target_label = f"HTTP observation for {key[1]}"
        elif destination is not None:
            target_label = destination.value
        else:
            continue
        identifier = _fingerprint((source, target, kind))
        label = f"{inventory.nodes[source].value} → {target_label}"
        entry = result.setdefault(identifier, _Entry(kind, label, row))
        for record in records.values():
            entry.fingerprints.setdefault(_reported_values(record, include_source=True), record)
    return result


def _scope_key(conn: DashboardConnection, assessment: AssessmentSummary) -> tuple | None:
    item = conn.execute(
        """SELECT CASE WHEN length(rules) <= 65536 THEN rules END FROM scope_revisions
            WHERE scope_id = ? AND revision = ?""",
        (str(assessment.scope_id), assessment.revision),
    ).fetchone()
    if item is None or item[0] is None:
        return None
    try:
        rules = ScopeRules.model_validate_json(item[0])
    except ValidationError:
        return None
    return (
        frozenset((rule.name, rule.include_subdomains) for rule in rules.domains),
        frozenset((rule.name, rule.include_subdomains) for rule in rules.excluded_domains),
        frozenset(rules.networks),
        frozenset(rules.excluded_networks),
        frozenset(rules.web_origins),
    )


def _compatibility(
    conn: DashboardConnection, baseline: AssessmentSummary, comparison: AssessmentSummary
) -> Compatibility:
    left = _scope_key(conn, baseline)
    right = _scope_key(conn, comparison)
    if left is None or right is None:
        return "unavailable"
    if (baseline.scope_id, baseline.revision) == (comparison.scope_id, comparison.revision):
        return "same_revision"
    return "equivalent_rules" if left == right else "different_rules"


def _day_conditions(query: ComparisonQuery, column: str) -> tuple[str, list[str]]:
    clauses = []
    params = []
    utc_day = reported_day(column)
    if query.start is not None:
        clauses.append(f" AND ({utc_day}) >= ?")
        params.append(query.start.isoformat())
    if query.end is not None:
        clauses.append(f" AND ({utc_day}) <= ?")
        params.append(query.end.isoformat())
    return "".join(clauses), params


def _quality(
    conn: DashboardConnection, assessment: AssessmentSummary, query: ComparisonQuery
) -> dict[str, int]:
    imports = ", ".join("?" for _ in _IMPORT_KINDS)
    duplicate = ", ".join("?" for _ in _DUPLICATE_REASONS)
    invalid = ", ".join("?" for _ in _INVALID_REASONS)
    days, params = _day_conditions(query, "occurred_at")
    counts = conn.execute(
        f"""SELECT COALESCE(SUM(allowed=1 AND reason NOT IN ({duplicate})),0),
                 COALESCE(SUM(allowed=0),0), COALESCE(SUM(reason IN ({duplicate})),0),
                 COALESCE(SUM(allowed=0 AND reason IN ({invalid})),0)
              FROM audit_events WHERE assessment_id=? AND scope_id=? AND revision=?
                AND kind IN ({imports}) {days}""",
        (
            *_DUPLICATE_REASONS,
            *_DUPLICATE_REASONS,
            *_INVALID_REASONS,
            str(assessment.assessment_id),
            str(assessment.scope_id),
            assessment.revision,
            *_IMPORT_KINDS,
            *params,
        ),
    ).fetchone()
    return dict(zip(("accepted", "rejected", "duplicates", "invalid"), counts, strict=True))


def _side(
    conn: DashboardConnection,
    assessment: AssessmentSummary,
    inventory: Inventory,
    query: ComparisonQuery,
) -> ComparisonSide:
    counts = dict.fromkeys(_EVIDENCE_COUNTS.values(), 0)
    counts["assets"] = len(inventory.nodes)
    counts["batches"] = 0
    dates, calendar = _day_conditions(query, "e.observed_at")
    timestamp_sql = (
        f"CASE WHEN ({reported_day('e.observed_at')}) IS NOT NULL "
        "THEN strftime('%Y-%m-%dT%H:%M:%f000+00:00', e.observed_at) END"
    )
    first, latest = [], []
    source_parts, source_params = [], []
    for kind, dataset in _DATASETS.items():
        if not _present(conn, dataset):
            continue
        where, binding = _filter_revision(assessment, dataset)
        source = f"FROM {dataset.table} e WHERE {where} {dates}"
        params = [*binding, *calendar]
        count, start, end = conn.execute(
            f"SELECT COUNT(*), MIN({timestamp_sql}), MAX({timestamp_sql}) {source}", params
        ).fetchone()
        counts[_EVIDENCE_COUNTS[kind]] = count
        if stamp := _safe_timestamp(start):
            first.append(stamp)
        if stamp := _safe_timestamp(end):
            latest.append(stamp)
        source_parts.append(f"SELECT e.source, COUNT(*) AS total {source} GROUP BY e.source")
        source_params.extend(params)
    source_sql = " UNION ALL ".join(source_parts)
    sources = conn.execute(
        f"""SELECT source, SUM(total) AS count FROM ({source_sql})
             GROUP BY source ORDER BY count DESC, source ASC LIMIT ?""",
        [*source_params, SOURCE_LIMIT + 1],
    ).fetchall()
    filtered_sources = [
        SourceCount(source=safe, count=count)
        for source, count in sources[:SOURCE_LIMIT]
        if (safe := source_label(source))
    ]
    batches = []
    provenance = "import_batches" in conn.optional_tables
    if provenance:
        imported, days = _day_conditions(query, "imported_at")
        binding = [str(assessment.assessment_id), assessment.revision, *days]
        where = f"WHERE assessment_id = ? AND scope_revision = ? {imported}"
        counts["batches"] = conn.execute(
            f"SELECT COUNT(*) FROM import_batches {where}", binding
        ).fetchone()[0]
        for batch, kind, stamp in conn.execute(
            f"""SELECT batch_id, evidence_kind, imported_at FROM import_batches {where}
                 ORDER BY imported_at DESC, batch_id ASC LIMIT ?""",
            [*binding, BATCH_LIMIT],
        ):
            identifier = _safe_uuid(batch)
            timestamp = _safe_timestamp(stamp)
            if identifier and timestamp and kind in _DATASETS:
                batches.append(
                    ComparisonBatch(batch_id=identifier, evidence_kind=kind, imported_at=timestamp)
                )
    return ComparisonSide(
        assessment_id=assessment.assessment_id,
        scope_id=assessment.scope_id,
        revision=assessment.revision,
        evidence_reviewed=inventory.scope.evidence_reviewed,
        evidence_total=inventory.scope.evidence_total,
        truncated=inventory.scope.truncated,
        counts=counts,
        quality=_quality(conn, assessment, query),
        sources=filtered_sources,
        sources_limited=len(sources) != len(filtered_sources),
        batch_provenance_available=provenance,
        recent_batches=batches,
        first_recorded_at=min(first, default=None),
        latest_recorded_at=max(latest, default=None),
    )


def _status(
    left: _Entry | None,
    right: _Entry | None,
    compatible: bool,
    baseline_limited: bool,
    comparison_limited: bool,
) -> ComparisonStatus:
    if (left and not left.matchable) or (right and not right.matchable):
        return "unable_to_determine"
    if left is not None and right is not None:
        if left.fingerprints.keys() == right.fingerprints.keys():
            return "present_in_both"
        return (
            "changed" if not baseline_limited and not comparison_limited else "unable_to_determine"
        )
    if not compatible:
        return "unable_to_determine"
    if left is None:
        return "unable_to_determine" if baseline_limited else "newly_observed"
    return "unable_to_determine" if comparison_limited else "not_present_in_comparison"


def _support(entry: _Entry | None, other: _Entry | None) -> EvidenceRow | None:
    if entry is None:
        return None
    if other is not None:
        differences = [
            row
            for fingerprint, row in entry.fingerprints.items()
            if fingerprint not in other.fingerprints
        ]
        if differences:
            reported = {_reported_values(row) for row in other.fingerprints.values()}
            return next(
                (row for row in differences if _reported_values(row) not in reported),
                differences[0],
            )
    return entry.evidence


def historical_comparison(
    conn: DashboardConnection, assessment_id: UUID, query: ComparisonQuery
) -> ComparisonReport:
    if assessment_id == query.comparison:
        raise DashboardError(422, "invalid_comparison", "Choose two different assessments.")
    repository = DashboardRepository(conn)
    baseline = repository.assessment(assessment_id)
    comparison = repository.assessment(query.comparison)
    compatibility = _compatibility(conn, baseline, comparison)
    filters = AssetQuery.model_validate(query.model_dump(mode="json", include={"start", "end"}))
    before, after = (
        _inventory(conn, assessment, filters, utc_dates=True)
        for assessment in (baseline, comparison)
    )
    project = {
        "assets": _asset_entries,
        "observations": _observation_entries,
        "relationships": _relationship_entries,
    }[query.category]
    left, right = project(before), project(after)
    counts = dict.fromkeys(get_args(ComparisonStatus), 0)
    matches = []
    for identifier in left.keys() | right.keys():
        a, b = left.get(identifier), right.get(identifier)
        anchor = b or a
        assert anchor is not None
        status = _status(
            a,
            b,
            compatibility in {"same_revision", "equivalent_rules"},
            before.scope.truncated,
            after.scope.truncated,
        )
        counts[status] += 1
        matches.append((anchor.kind, anchor.label, identifier, status))
    matches.sort()
    start = (query.page - 1) * query.page_size
    items = [
        ComparisonItem(
            id=identifier,
            kind=kind,
            label=label,
            status=status,
            baseline=_support(left.get(identifier), right.get(identifier)),
            comparison=_support(right.get(identifier), left.get(identifier)),
        )
        for kind, label, identifier, status in matches[start : start + query.page_size]
    ]
    return ComparisonReport(
        baseline=_side(conn, baseline, before, query),
        comparison=_side(conn, comparison, after, query),
        compatibility=compatibility,
        category=query.category,
        start=query.start,
        end=query.end,
        page=query.page,
        page_size=query.page_size,
        total=len(matches),
        statuses=counts,
        items=items,
    )
