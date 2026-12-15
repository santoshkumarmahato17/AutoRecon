"""Dashboard query contracts and explicit response projections."""

from datetime import UTC, date, datetime, timedelta
from typing import Annotated, Literal, Self, get_args
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

from autorecon.core.exceptions import ConfigurationError
from autorecon.core.scope import Reason, ScopeRules, canonical_domain
from autorecon.dashboard_api.errors import DatabaseStatus
from autorecon.models.hostnames import validate_source_label
from autorecon.models.http_observations import ErrorCategory, Outcome

ScopeStatus = Literal["active", "not_yet_valid", "expired"]
TlsStatus = Literal["valid", "invalid", "unknown", "not_applicable"]
StatusFamily = Literal["1xx", "2xx", "3xx", "4xx", "5xx"]
AuditKind = Literal[
    "authorization",
    "scope_revision",
    "target",
    "dns",
    "peer",
    "redirect",
    "hostname_import",
    "http_import",
    "port_import",
    "directory_import",
    "cleanup",
]
AUDIT_KINDS = frozenset(get_args(AuditKind))
APPROVAL_REASONS = frozenset(
    {"initial_approval", "scope_changed", "authorization_renewed", "correction"}
)
HTTP_ERRORS = frozenset(get_args(ErrorCategory))
AUDIT_REASONS = (
    APPROVAL_REASONS
    | HTTP_ERRORS
    | frozenset(get_args(Reason))
    | {
        "assessment_acknowledged",
        "operator_acknowledgement_required",
        "scope_revision_changed",
        "accepted",
        "duplicate",
        "limit_reached",
        "invalid_hostname",
        "outside_parent_domain",
        "invalid_http_observation",
        "hostname_not_in_assessment",
        "observation_outside_approval",
        "conflicting_dns_evidence",
        "reachable",
        "retention_cleanup",
        "port_observation_accepted",
        "duplicate_port_observation",
        "directory_observation_accepted",
        "duplicate_directory_observation",
        "assessment_mismatch",
        "scope_revision_mismatch",
        "target_mismatch",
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
    }
)
PageNumber = Annotated[int, Field(ge=1, le=10_000)]
PageSize = Annotated[int, Field(ge=1, le=100)]
MAX_CALENDAR_DATES = 366


def utc_text(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="microseconds")


def hostname_value(value: str) -> str:
    if len(value) > 254 or not value.isprintable() or any(char.isspace() for char in value):
        raise ValueError("Expected a hostname.")
    return canonical_domain(value)


def source_label(value: str) -> str | None:
    try:
        validate_source_label(value)
    except ConfigurationError:
        return None
    return value


class QueryModel(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class PagingQuery(QueryModel):
    page: PageNumber = 1
    page_size: PageSize = 25


class AssessmentQuery(PagingQuery):
    scope_status: ScopeStatus | None = None
    sort: Literal["approved_at", "expires_at"] = "approved_at"
    direction: Literal["asc", "desc"] = "desc"


class OverviewQuery(QueryModel):
    days: int = 30

    @field_validator("days")
    @classmethod
    def allowed_days(cls, value: int) -> int:
        if value not in {7, 30, 90}:
            raise ValueError("Expected 7, 30, or 90 days.")
        return value


class HostnameQuery(PagingQuery):
    q: Annotated[str, Field(min_length=1, max_length=253)] | None = None
    source: Annotated[str, Field(min_length=1, max_length=64)] | None = None
    has_observation: bool | None = None
    decision: Literal["accepted", "rejected"] | None = None
    sort: Literal["hostname", "first_seen_at"] = "hostname"
    direction: Literal["asc", "desc"] = "asc"

    @field_validator("source")
    @classmethod
    def valid_source(cls, value: str | None) -> str | None:
        if value is not None and source_label(value) is None:
            raise ValueError("Expected a source label.")
        return value


class HostnameDetailQuery(QueryModel):
    provenance_page: PageNumber = 1
    observation_page: PageNumber = 1
    page_size: PageSize = 25


class TimeRangeQuery(PagingQuery):
    from_: AwareDatetime | None = Field(default=None, alias="from")
    to: AwareDatetime | None = None

    @field_validator("from_", "to", mode="before")
    @classmethod
    def iso_timestamp_only(cls, value: object) -> object:
        if value is not None and (
            not isinstance(value, str) or len(value) > 64 or "T" not in value
        ):
            raise ValueError("Expected an ISO 8601 timestamp.")
        return value

    @model_validator(mode="after")
    def bounded_range(self) -> Self:
        start, end = self.from_, self.to
        max_window = timedelta(days=366)
        try:
            start = start.astimezone(UTC) if start is not None else None
            end = end.astimezone(UTC) if end is not None else None
            if start is not None and end is None:
                end = start + max_window
            if end is not None and start is None:
                start = end - max_window
        except OverflowError:
            raise ValueError("Date range is outside the supported dates.") from None
        if start is not None and end is not None and not timedelta() < end - start <= max_window:
            raise ValueError("Expected a positive date range of at most 366 days.")
        self.from_, self.to = start, end
        return self


class ObservationQuery(TimeRangeQuery):
    hostname: Annotated[str, Field(max_length=254)] | None = None
    scheme: Literal["http", "https"] | None = None
    outcome: Outcome | None = None
    status_family: StatusFamily | None = None
    http_status: Annotated[int, Field(ge=100, le=599)] | None = None
    tls_status: TlsStatus | None = None
    sort: Literal["observed_at", "hostname", "http_status"] = "observed_at"
    direction: Literal["asc", "desc"] = "desc"

    @field_validator("hostname")
    @classmethod
    def valid_hostname(cls, value: str | None) -> str | None:
        return hostname_value(value) if value is not None else None


class AuditQuery(TimeRangeQuery):
    kind: AuditKind | None = None
    reason: Annotated[str, Field(min_length=1, max_length=64)] | None = None
    decision: Literal["allowed", "denied", "unrecorded"] | None = None
    revision: Annotated[int, Field(ge=1, le=2_147_483_647)] | None = None
    sort: Literal["occurred_at"] = "occurred_at"
    direction: Literal["asc", "desc"] = "desc"

    @field_validator("reason")
    @classmethod
    def known_reason(cls, value: str | None) -> str | None:
        if value is not None and value not in AUDIT_REASONS:
            raise ValueError("Unknown audit reason.")
        return value


class Health(BaseModel):
    status: Literal["ok", "unavailable"]
    database_status: DatabaseStatus
    read_only: Literal[True] = True
    api_version: str


class Page[T](BaseModel):
    items: list[T]
    page: int
    page_size: int
    total: int


class AssessmentContext(BaseModel):
    assessment_id: UUID
    scope_id: UUID
    revision: int


class ScopedPage[T](AssessmentContext, Page[T]):
    pass


class AssessmentSummary(AssessmentContext):
    approved_at: AwareDatetime
    expires_at: AwareDatetime
    scope_status: ScopeStatus
    assessment_started_at: AwareDatetime | None
    target: None = None
    status: None = None
    created_at: None = None


class RevisionSummary(BaseModel):
    revision: int
    approved_at: AwareDatetime
    expires_at: AwareDatetime
    reason: str


class ScopeDetails(BaseModel):
    pinned: RevisionSummary
    acknowledged: bool
    rules: ScopeRules
    history: list[RevisionSummary]
    history_total: int


class HostnameSummary(BaseModel):
    hostname: str
    first_seen_at: AwareDatetime
    source_count: int
    sources_preview: list[str]
    provenance_count: int
    http_observation_count: int
    latest_http_observed_at: AwareDatetime | None
    validation_decision: Literal["accepted"] = "accepted"


class HostnameProvenance(BaseModel):
    source: str | None
    original_hostname: str | None
    observed_at: AwareDatetime


class HTTPMetadata(BaseModel):
    content_type: str | None = None
    tls_valid: bool | None = None
    tls_expires_at: AwareDatetime | None = None
    response_time_ms: float | None = None


class HTTPObservation(BaseModel):
    observation_id: int
    hostname: str
    scheme: Literal["http", "https"]
    port: Literal[80, 443]
    outcome: Outcome
    http_status: Annotated[int, Field(ge=100, le=599)] | None
    error_category: ErrorCategory | None
    final_origin: str | None
    observed_at: AwareDatetime
    imported_at: AwareDatetime
    source: str | None
    tls_status: TlsStatus
    metadata: HTTPMetadata


class HostnameDetail(AssessmentContext):
    hostname: HostnameSummary
    provenance: Page[HostnameProvenance]
    observations: Page[HTTPObservation]
    rejection_reason: None = None
    related_audit_events: None = None


class AuditEvent(BaseModel):
    event_id: int
    occurred_at: AwareDatetime
    kind: str
    allowed: bool | None
    reason: str


class OverviewTotals(BaseModel):
    accepted_hostnames: int
    hostname_rejection_decisions: int
    http_observations: int
    hostnames_with_http: int
    hostnames_without_http: int
    audit_events: int


class SourceCount(BaseModel):
    source: str
    hostname_count: int


class DailyCount(BaseModel):
    date: date
    hostnames_first_seen: int
    http_observations: int
    audit_events: int


class Overview(AssessmentContext):
    assessment: AssessmentSummary
    scope: ScopeDetails
    totals: OverviewTotals
    http_response_counts: dict[StatusFamily, int]
    hostname_sources: list[SourceCount]
    endpoint_outcomes: dict[Outcome, int]
    daily_counts: list[DailyCount]
    recent_audit: list[AuditEvent]
