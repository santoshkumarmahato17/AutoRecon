"""The loopback assessment dashboard GET endpoints."""

from collections.abc import Callable
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Path, Query, Request, Response
from pydantic import Field, ValidationError, model_validator

from autorecon import __version__
from autorecon.core.exceptions import ConfigurationError, StorageError
from autorecon.dashboard_api.analytics import AnalyticsQuery, AnalyticsReport, analytics_report
from autorecon.dashboard_api.assets import (
    AssetDetail,
    AssetHistory,
    AssetHistoryQuery,
    AssetPage,
    AssetQuery,
    asset_detail,
    asset_history,
    assets,
)
from autorecon.dashboard_api.database import DashboardConnection, ReadOnlyDatabase
from autorecon.dashboard_api.errors import DashboardError, DatabaseUnavailable
from autorecon.dashboard_api.historical_comparison import (
    ComparisonQuery,
    ComparisonReport,
    historical_comparison,
)
from autorecon.dashboard_api.intelligence import (
    EvidencePage,
    EvidenceQuery,
    IntelligenceSummary,
    SystemHealth,
    evidence_page,
    intelligence_summary,
    system_health,
)
from autorecon.dashboard_api.monitoring import (
    RULES,
    MonitoringPage,
    MonitoringQuery,
    Rule,
    read_monitoring,
)
from autorecon.dashboard_api.repository import DashboardRepository
from autorecon.dashboard_api.schemas import (
    AssessmentQuery,
    AssessmentSummary,
    AuditEvent,
    AuditQuery,
    Health,
    HostnameDetail,
    HostnameDetailQuery,
    HostnameQuery,
    HostnameSummary,
    HTTPObservation,
    ObservationQuery,
    Overview,
    OverviewQuery,
    Page,
    ScopedPage,
    hostname_value,
)
from autorecon.integrations.supplied_tools import adapter_status
from autorecon.reporting.export import (
    ExportFormat,
    build_intelligence_artifact,
    intelligence_metadata,
)
from autorecon.reporting.intelligence import ReportQuery, collect_intelligence_report

router = APIRouter(prefix="/api")
AssessmentID = Annotated[
    str, Path(pattern=r"^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
]
AssetID = Annotated[str, Path(pattern=r"^[0-9a-f]{64}$")]


class ReportRequest(ReportQuery):
    format: Literal["json", "csv", "html", "pdf"] | None = None
    expected_snapshot: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")] | None = None

    @model_validator(mode="after")
    def snapshot_requires_export(self):
        if self.expected_snapshot is not None and self.format is None:
            raise ValueError("A snapshot precondition requires an export format.")
        return self


def database_for(request: Request) -> ReadOnlyDatabase:
    return request.app.state.database


def _read[T](database: ReadOnlyDatabase, query: Callable[[DashboardRepository], T]) -> T:
    """Open and consume the connection on the calling route's worker thread."""
    try:
        with database.connect() as connection:
            return query(DashboardRepository(connection))
    except (ValidationError, ValueError):
        raise DatabaseUnavailable("incompatible") from None


Database = Annotated[ReadOnlyDatabase, Depends(database_for)]


def _read_intelligence[T](
    database: ReadOnlyDatabase, query: Callable[[DashboardConnection], T]
) -> T:
    try:
        with database.connect(intelligence=True) as connection:
            return query(connection)
    except (ValidationError, ValueError):
        raise DatabaseUnavailable("incompatible") from None


@router.get("/intelligence/{assessment_id}")
def assessment_intelligence(assessment_id: AssessmentID, database: Database) -> IntelligenceSummary:
    return _read_intelligence(
        database, lambda conn: intelligence_summary(conn, UUID(assessment_id))
    )


@router.get("/intelligence/{assessment_id}/evidence")
def assessment_evidence(
    assessment_id: AssessmentID, query: Annotated[EvidenceQuery, Query()], database: Database
) -> EvidencePage:
    return _read_intelligence(
        database, lambda conn: evidence_page(conn, UUID(assessment_id), query)
    )


@router.get("/intelligence/{assessment_id}/analytics")
def assessment_analytics(
    assessment_id: AssessmentID, query: Annotated[AnalyticsQuery, Query()], database: Database
) -> AnalyticsReport:
    return _read_intelligence(
        database, lambda conn: analytics_report(conn, UUID(assessment_id), query)
    )


@router.get("/intelligence/{assessment_id}/comparison")
def assessment_comparison(
    assessment_id: AssessmentID, query: Annotated[ComparisonQuery, Query()], database: Database
) -> ComparisonReport:
    return _read_intelligence(
        database, lambda conn: historical_comparison(conn, UUID(assessment_id), query)
    )


@router.get("/intelligence/{assessment_id}/report")
def assessment_report(
    assessment_id: AssessmentID, query: Annotated[ReportRequest, Query()], database: Database
) -> dict:
    snapshot = _read_intelligence(
        database, lambda conn: collect_intelligence_report(conn, UUID(assessment_id), query)
    )
    try:
        metadata = intelligence_metadata(snapshot)
        if query.format is None:
            return {"metadata": metadata, "snapshot": snapshot}
        if (
            query.expected_snapshot is not None
            and query.expected_snapshot != metadata["snapshot_sha256"]
        ):
            raise DashboardError(
                409, "snapshot_changed", "Evidence changed. Refresh the report preview."
            )
        return build_intelligence_artifact(snapshot, ExportFormat(query.format))
    except (ConfigurationError, StorageError):
        raise DashboardError(
            422, "report_export_failed", "The selected report could not be rendered."
        ) from None


@router.get("/system/health")
def local_system_health(database: Database) -> SystemHealth:
    return _read_intelligence(database, system_health)


@router.get("/events")
def monitoring_events(
    request: Request, query: Annotated[MonitoringQuery, Query()], database: Database
) -> MonitoringPage:
    return read_monitoring(
        database,
        query,
        request.app.state.monitoring,
        journal_path=request.app.state.event_db,
        evidence_path=request.app.state.evidence_path,
    )


@router.get("/events/rules")
def monitoring_rules() -> dict[str, Rule]:
    return RULES


@router.get("/tool-integrations")
def tool_integrations() -> list[dict]:
    return adapter_status()


@router.get("/intelligence/{assessment_id}/assets")
def assessment_assets(
    assessment_id: AssessmentID, query: Annotated[AssetQuery, Query()], database: Database
) -> AssetPage:
    return _read_intelligence(database, lambda conn: assets(conn, UUID(assessment_id), query))


@router.get("/intelligence/{assessment_id}/assets/{asset_id}")
def assessment_asset_detail(
    assessment_id: AssessmentID,
    asset_id: AssetID,
    database: Database,
    query: Annotated[AssetQuery, Query()],
) -> AssetDetail:
    return _read_intelligence(
        database, lambda conn: asset_detail(conn, UUID(assessment_id), asset_id, query)
    )


@router.get("/intelligence/{assessment_id}/assets/{asset_id}/history")
def assessment_asset_history(
    assessment_id: AssessmentID,
    asset_id: AssetID,
    database: Database,
    query: Annotated[AssetHistoryQuery, Query()],
) -> AssetHistory:
    return _read_intelligence(
        database, lambda conn: asset_history(conn, UUID(assessment_id), asset_id, query)
    )


@router.get("/health")
def health(database: Database, response: Response) -> Health:
    state = database.status()
    ready = state == "ready"
    response.status_code = 200 if ready else 503
    return Health(
        status="ok" if ready else "unavailable", database_status=state, api_version=__version__
    )


@router.get("/assessments")
def assessments(
    query: Annotated[AssessmentQuery, Query()], database: Database
) -> Page[AssessmentSummary]:
    return _read(database, lambda repository: repository.assessments(query))


@router.get("/assessments/{assessment_id}/overview")
def overview(
    assessment_id: AssessmentID, query: Annotated[OverviewQuery, Query()], database: Database
) -> Overview:
    return _read(database, lambda repository: repository.overview(UUID(assessment_id), query.days))


@router.get("/assessments/{assessment_id}/hostnames")
def hostnames(
    assessment_id: AssessmentID, query: Annotated[HostnameQuery, Query()], database: Database
) -> ScopedPage[HostnameSummary]:
    return _read(database, lambda repository: repository.hostnames(UUID(assessment_id), query))


@router.get("/assessments/{assessment_id}/hostnames/{hostname}")
def hostname_detail(
    assessment_id: AssessmentID,
    hostname: Annotated[str, Path(max_length=254)],
    query: Annotated[HostnameDetailQuery, Query()],
    database: Database,
) -> HostnameDetail:
    try:
        normalized = hostname_value(hostname)
    except ValueError:
        raise DashboardError(422, "invalid_input", "Invalid hostname.") from None
    return _read(
        database,
        lambda repository: repository.hostname_detail(UUID(assessment_id), normalized, query),
    )


@router.get("/assessments/{assessment_id}/observations")
def observations(
    assessment_id: AssessmentID, query: Annotated[ObservationQuery, Query()], database: Database
) -> ScopedPage[HTTPObservation]:
    return _read(database, lambda repository: repository.observations(UUID(assessment_id), query))


@router.get("/assessments/{assessment_id}/audit")
def audit(
    assessment_id: AssessmentID, query: Annotated[AuditQuery, Query()], database: Database
) -> ScopedPage[AuditEvent]:
    return _read(database, lambda repository: repository.audit(UUID(assessment_id), query))
