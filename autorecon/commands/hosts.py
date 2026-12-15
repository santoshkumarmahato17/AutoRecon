"""CLI for importing supplied HTTP observations."""

from pathlib import Path
from typing import Annotated
from uuid import UUID

import typer
from rich.console import Console
from rich.table import Table

from autorecon.commands import preflight
from autorecon.commands._common import (
    command_errors,
    command_settings,
    open_import_records,
    prepare_evidence_import,
)
from autorecon.commands._events import operation
from autorecon.models.http_observations import MAX_HTTP_RECORDS
from autorecon.storage.scope_review import ScopeReview


def hosts(
    ctx: typer.Context,
    target: Annotated[str, typer.Option("--target", help="Base domain for supplied observations.")],
    input_file: Annotated[
        Path | None, typer.Option("--input", help="Local UTF-8 JSON Lines file.")
    ] = None,
    scope_db: Annotated[Path | None, typer.Option(help="Existing scope database.")] = None,
    assessment_id: Annotated[
        UUID | None, typer.Option(help="Existing approved assessment UUID.")
    ] = None,
    authorized: Annotated[
        bool, typer.Option(help="Acknowledge authorization for the import.")
    ] = False,
    dry_run: Annotated[
        bool, typer.Option(help="Validate the assessment and paths without writing.")
    ] = False,
    source: Annotated[str, typer.Option(help="Provenance label for the supplied file.")] = "file",
) -> None:
    """Import supplied HTTP observations for previously accepted hostnames."""
    if (
        input_file is None
        and scope_db is None
        and assessment_id is None
        and not authorized
        and not dry_run
        and source == "file"
    ):
        preflight.hosts(ctx, target)
        return
    with (
        command_errors(ctx),
        operation(
            "import_http",
            scope_db,
            assessment_id,
            enabled=authorized and not dry_run,
            protected=(input_file,) if input_file is not None else (),
        ) as attempt,
    ):
        settings = command_settings(ctx)
        database, assessment_id = prepare_evidence_import(
            target.strip(),
            scope_db,
            assessment_id,
            input_file,
            authorized=authorized,
            dry_run=dry_run,
            source=source,
        )
        if dry_run:
            Console().print(
                "[green]Dry run passed.[/green] Assessment and import options are valid."
            )
            return
        assert input_file is not None
        with open_import_records(input_file, settings, MAX_HTTP_RECORDS) as records:
            summary = ScopeReview(
                database, initialize=False, import_trace=attempt.trace
            ).import_http_observations(
                assessment_id,
                target.strip(),
                records,
                source=source,
                workers=settings.evidence_workers,
                queue_size=settings.evidence_queue_size,
            )
        attempt.succeeded()
        table = Table(
            "Received",
            "Reachable",
            "Unreachable",
            "Rejected",
            "Failed",
            title="Supplied HTTP observations",
        )
        table.add_row(
            str(summary.received),
            str(summary.reachable),
            str(summary.unreachable),
            str(summary.rejected),
            str(summary.failed),
        )
        Console().print(table)
