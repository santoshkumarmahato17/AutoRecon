"""CLI for importing local, supplied hostname observations."""

from pathlib import Path
from typing import Annotated
from uuid import UUID

import typer
from rich.console import Console
from rich.table import Table

from autorecon.commands._common import (
    command_errors,
    command_settings,
    open_import_records,
    prepare_evidence_import,
    unavailable,
)
from autorecon.commands._events import operation
from autorecon.core.exceptions import TargetValidationError
from autorecon.core.scope import canonical_domain
from autorecon.models.hostnames import MAX_HOSTNAME_ROWS
from autorecon.storage.scope_review import ScopeReview


def subdomains(
    ctx: typer.Context,
    target: Annotated[
        str, typer.Option("--target", help="Base domain for the supplied hostnames.")
    ],
    input_file: Annotated[
        Path | None, typer.Option("--input", help="Local UTF-8 hostname file.")
    ] = None,
    scope_db: Annotated[
        Path | None, typer.Option("--scope-db", help="Existing scope database.")
    ] = None,
    assessment_id: Annotated[
        UUID | None, typer.Option("--assessment-id", help="Existing approved assessment UUID.")
    ] = None,
    authorized: Annotated[
        bool,
        typer.Option("--authorized", help="Acknowledge authorization for this evidence import."),
    ] = False,
    dry_run: Annotated[
        bool, typer.Option(help="Check the assessment and options without writing.")
    ] = False,
    source: Annotated[str, typer.Option(help="Provenance label for the supplied file.")] = "file",
    max_accepted: Annotated[
        int | None,
        typer.Option(
            min=1, max=MAX_HOSTNAME_ROWS, help="Maximum new hostnames to save in this import."
        ),
    ] = None,
) -> None:
    """Import supplied hostname observations under an approved assessment."""
    with (
        command_errors(ctx),
        operation(
            "import_hostname",
            scope_db,
            assessment_id,
            enabled=authorized and not dry_run,
            protected=(input_file,) if input_file is not None else (),
        ) as attempt,
    ):
        try:
            parent = canonical_domain(target.strip())
        except ValueError:
            raise TargetValidationError("Invalid --target. Supply a valid domain name.") from None
        settings = command_settings(ctx, hostname_max_accepted=max_accepted)
        if (
            input_file is None
            and scope_db is None
            and assessment_id is None
            and not authorized
            and not dry_run
            and source == "file"
            and max_accepted is None
        ):
            unavailable(
                "Target syntax is valid. Subdomain enumeration is unavailable. "
                "Use --input to import supplied evidence."
            )
        database, assessment_id = prepare_evidence_import(
            parent,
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
        with open_import_records(input_file, settings, MAX_HOSTNAME_ROWS) as records:
            summary = ScopeReview(
                database, initialize=False, import_trace=attempt.trace
            ).import_hostnames(
                assessment_id,
                parent,
                records,
                source=source,
                max_accepted=settings.hostname_max_accepted,
                workers=settings.evidence_workers,
                queue_size=settings.evidence_queue_size,
            )
        attempt.succeeded()
        table = Table(
            "Discovered", "Accepted", "Rejected", "Duplicates", title="Local hostname import"
        )
        table.add_row(
            *(
                str(value)
                for value in (
                    summary.discovered,
                    summary.accepted,
                    summary.rejected,
                    summary.duplicates,
                )
            )
        )
        Console().print(table)
