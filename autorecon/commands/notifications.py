"""Read and acknowledge retained notifications through a trusted local CLI."""

import re
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID

import typer

from autorecon.commands._common import command_errors, command_settings
from autorecon.core.exceptions import AuthorizationError, ConfigurationError
from autorecon.dashboard_api.database import ReadOnlyDatabase
from autorecon.dashboard_api.monitoring import MonitoringEvent, MonitoringQuery, read_monitoring
from autorecon.storage.assessment_history import AssessmentHistory
from autorecon.storage.events import EventJournal, event_path, scope_key

app = typer.Typer(help="List or acknowledge local notifications.", no_args_is_help=True)
ScopeDB = Annotated[Path, typer.Option(help="Local assessment database used by the dashboard.")]
Assessment = Annotated[UUID | None, typer.Option(help="Optional pinned assessment filter.")]
Operator = Annotated[UUID | None, typer.Option(help="Recorded owner of an assessment.")]
Authorized = Annotated[bool, typer.Option(help="Acknowledge local notification access.")]
Identifier = Annotated[
    str, typer.Argument(help="Stable notification ID from the list or dashboard.")
]


def _check_owner(path: Path, assessment: UUID | None, operator: UUID | None) -> None:
    if assessment is not None:
        if operator is None:
            raise AuthorizationError("A recorded assessment operator is required.")
        AssessmentHistory(path).require_owner(assessment, operator, acknowledged=True)


def _read(
    ctx: typer.Context,
    path: Path,
    assessment: UUID | None,
    *,
    identifier: str | None = None,
    page: int = 1,
):
    source = "cli" if identifier and identifier.startswith("cli:") else None
    query = MonitoringQuery(assessment=assessment, source=source, page=page)
    return read_monitoring(
        ReadOnlyDatabase(path),
        query,
        command_settings(ctx),
        journal_path=event_path(),
        evidence_path=path,
        notification_id=identifier,
        global_only=identifier is None and assessment is None,
    )


def _display(event: MonitoringEvent) -> None:
    typer.echo(f"{event.id}  {event.status.upper()}  {event.title}")


@app.command("list")
def list_notifications(
    ctx: typer.Context,
    scope_db: ScopeDB,
    assessment_id: Assessment = None,
    operator_id: Operator = None,
    authorized: Authorized = False,
    page: Annotated[int, typer.Option(min=1, max=10_000)] = 1,
) -> None:
    """List local or owner-authorized assessment notifications."""
    with command_errors(ctx):
        if not authorized:
            raise AuthorizationError("Explicit acknowledgement is required.")
        _check_owner(scope_db, assessment_id, operator_id)
        result = _read(ctx, scope_db, assessment_id, page=page)
        for event in result.items:
            _display(event)
        typer.echo(f"{result.total} matching notifications in the current window.")


def _action(
    ctx: typer.Context,
    notification_id: str,
    scope_db: Path,
    assessment_id: UUID | None,
    operator_id: UUID | None,
    authorized: bool,
    target: Literal["reviewed", "resolved"] | None,
) -> None:
    with command_errors(ctx):
        if not authorized:
            raise AuthorizationError("Explicit acknowledgement is required.")
        if not re.fullmatch(r"[a-z0-9_:-]{1,240}", notification_id):
            raise ConfigurationError("Supply a valid notification identifier.")
        _check_owner(scope_db, assessment_id, operator_id)
        result = _read(ctx, scope_db, assessment_id, identifier=notification_id)
        if not result.items:
            raise ConfigurationError("The notification is unavailable in the current window.")
        event = result.items[0]
        _check_owner(scope_db, event.assessment_id, operator_id)
        if target is None:
            _display(event)
            return
        path = event_path()
        if path is None:
            raise ConfigurationError("Set AUTORECON_EVENT_DB to a separate local journal file.")
        EventJournal(path, scope_db).transition(
            scope_key(scope_db) or "",
            event.id,
            event.assessment_id,
            operator_id,
            event.status,
            target,
        )
        typer.echo(f"Notification {target}.")


@app.command()
def status(
    ctx: typer.Context,
    notification_id: Identifier,
    scope_db: ScopeDB,
    assessment_id: Assessment = None,
    operator_id: Operator = None,
    authorized: Authorized = False,
) -> None:
    """Read a notification's current state."""
    _action(ctx, notification_id, scope_db, assessment_id, operator_id, authorized, None)


@app.command()
def review(
    ctx: typer.Context,
    notification_id: Identifier,
    scope_db: ScopeDB,
    assessment_id: Assessment = None,
    operator_id: Operator = None,
    authorized: Authorized = False,
) -> None:
    """Record that an operator reviewed a new notification."""
    _action(ctx, notification_id, scope_db, assessment_id, operator_id, authorized, "reviewed")


@app.command()
def resolve(
    ctx: typer.Context,
    notification_id: Identifier,
    scope_db: ScopeDB,
    assessment_id: Assessment = None,
    operator_id: Operator = None,
    authorized: Authorized = False,
) -> None:
    """Resolve a previously reviewed notification."""
    _action(ctx, notification_id, scope_db, assessment_id, operator_id, authorized, "resolved")
