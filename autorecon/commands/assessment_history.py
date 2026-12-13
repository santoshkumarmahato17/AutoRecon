"""CLI commands for assessment history and authorized local administration."""

from pathlib import Path
from typing import Annotated
from uuid import UUID

import typer
from rich.console import Console
from rich.text import Text

from autorecon.commands._common import command_errors, command_settings
from autorecon.core.exceptions import ConfigurationError
from autorecon.models.supplied_evidence import MAX_SQLITE_INTEGER
from autorecon.storage.assessment_history import (
    DEFAULT_HISTORY_LIMIT,
    MAX_HISTORY_LIMIT,
    AssessmentHistory,
    AssessmentState,
)

ScopeDB = Annotated[Path, typer.Option("--scope-db", help="Existing local scope database.")]
AssessmentID = Annotated[UUID, typer.Option("--assessment-id", help="Assessment UUID.")]
OperatorID = Annotated[UUID, typer.Option("--operator-id", help="Recorded operator UUID.")]
Authorized = Annotated[
    bool, typer.Option("--authorized", help="Acknowledge local operator authorization.")
]
Limit = Annotated[
    int, typer.Option("--limit", min=1, max=MAX_HISTORY_LIMIT, help="Maximum rows on this page.")
]
Offset = Annotated[
    int, typer.Option("--offset", min=0, max=MAX_SQLITE_INTEGER, help="Skip this many rows.")
]


def register(app: typer.Typer) -> None:
    app.command("history")(history)
    app.command("imports")(imports)
    app.command("transition")(transition)
    app.command("cleanup")(cleanup)


def _history(ctx: typer.Context, scope_db: Path, authorized: bool) -> AssessmentHistory:
    if not authorized:
        raise ConfigurationError("Explicit --authorized acknowledgement is required.")
    command_settings(ctx)
    return AssessmentHistory(scope_db)


def history(
    ctx: typer.Context,
    scope_db: ScopeDB,
    operator_id: OperatorID,
    authorized: Authorized = False,
    assessment_id: Annotated[UUID | None, typer.Option("--assessment-id")] = None,
    limit: Limit = DEFAULT_HISTORY_LIMIT,
    offset: Offset = 0,
) -> None:
    """List a page of owned assessments and their evidence counts."""
    with command_errors(ctx):
        rows = _history(ctx, scope_db, authorized).list_assessments(
            operator_id,
            acknowledged=authorized,
            assessment_id=assessment_id,
            limit=limit,
            offset=offset,
        )
        console = Console()
        console.print(f"Assessment history — {len(rows)} result(s)")
        for row in rows:
            console.print(Text(f"{row.assessment_id}  {row.state.value}"))
            console.print(Text(f"  Scope {row.scope_id} revision {row.scope_revision}"))
            console.print(Text(f"  Operator {row.operator_id}"))
            created = row.created_at.isoformat() if row.created_at else "unavailable"
            changed = row.changed_at.isoformat() if row.changed_at else "unavailable"
            console.print(Text(f"  Created {created}  •  State changed {changed}"))
            console.print(Text(f"  Approval expires {row.expires_at.isoformat()}"))
            hostnames, http, ports, directories = row.counts
            console.print(
                Text(
                    f"  Evidence rows  hostnames={hostnames}  http={http}  ports={ports}  "
                    f"directories={directories}"
                )
            )


def imports(
    ctx: typer.Context,
    scope_db: ScopeDB,
    assessment_id: AssessmentID,
    operator_id: OperatorID,
    authorized: Authorized = False,
    limit: Limit = DEFAULT_HISTORY_LIMIT,
    offset: Offset = 0,
) -> None:
    """List a page of import batches for an owned assessment."""
    with command_errors(ctx):
        rows = _history(ctx, scope_db, authorized).list_imports(
            assessment_id,
            operator_id,
            acknowledged=authorized,
            limit=limit,
            offset=offset,
        )
        console = Console()
        console.print(f"Import history — {len(rows)} result(s)")
        for row in rows:
            console.print(
                Text(f"{row.batch_id}  {row.evidence_kind}  {row.imported_at.isoformat()}")
            )
            console.print(Text(f"  Assessment {row.assessment_id} revision {row.scope_revision}"))
            console.print(
                Text(
                    f"  Accepted {row.accepted}  •  Rejected {row.rejected}"
                    f"  •  Duplicates {row.duplicates}"
                )
            )
            if row.sources:
                shown = ", ".join(row.sources[:5])
                extra = len(row.sources) - min(5, len(row.sources))
                console.print(Text(f"  Sources {shown}" + (f" and {extra} more" if extra else "")))
            for reason, count in sorted(row.rejection_reasons.items()):
                console.print(Text(f"  Rejection {reason}  {count}"))


def transition(
    ctx: typer.Context,
    scope_db: ScopeDB,
    assessment_id: AssessmentID,
    operator_id: OperatorID,
    state: Annotated[AssessmentState, typer.Option("--state", help="New assessment state.")],
    authorized: Authorized = False,
) -> None:
    """Record a permitted transition for an owned assessment."""
    with command_errors(ctx):
        result = _history(ctx, scope_db, authorized).transition(
            assessment_id, operator_id, state, acknowledged=authorized
        )
        Console().print(f"Assessment {assessment_id} is now {result.value}.")


def cleanup(
    ctx: typer.Context,
    scope_db: ScopeDB,
    assessment_id: AssessmentID,
    operator_id: OperatorID,
    authorized: Authorized = False,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Preview eligible audit events.")
    ] = False,
    execute: Annotated[bool, typer.Option("--execute", help="Apply audit retention.")] = False,
    confirm: Annotated[bool, typer.Option("--confirm", help="Confirm the audit deletion.")] = False,
) -> None:
    """Preview or prune expired transient audit events for a closed assessment."""
    with command_errors(ctx):
        if dry_run and execute:
            raise ConfigurationError("Choose either --dry-run or --execute.")
        result = _history(ctx, scope_db, authorized).cleanup_audit(
            assessment_id,
            operator_id,
            acknowledged=authorized,
            execute=execute,
            confirm=confirm,
        )
        verb = "Removed" if execute else "Eligible for removal"
        Console().print(f"{verb} — {result} audit event(s)")
