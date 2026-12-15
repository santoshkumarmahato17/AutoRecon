"""Import externally supplied directory observations from a local file."""

from pathlib import Path
from typing import Annotated
from uuid import UUID

import typer
from rich.console import Console
from rich.table import Table

from autorecon.commands import preflight
from autorecon.commands._common import command_errors, command_settings, open_import_records
from autorecon.commands._events import operation
from autorecon.core.exceptions import ConfigurationError
from autorecon.models.directory_observations import (
    DIRECTORY_CLASSIFICATIONS,
    MAX_DIRECTORY_RECORDS,
    DirectoryImportSummary,
)
from autorecon.storage.scope_review import ScopeReview
from autorecon.utils.evidence_file import require_local_file

app = typer.Typer(
    help="Validate a URL or import supplied directory evidence offline.",
    invoke_without_command=True,
)
app.callback()(preflight.directories)


@app.command("import")
def import_observations(
    ctx: typer.Context,
    scope_db: Annotated[Path, typer.Option(help="Existing scope database.")],
    assessment_id: Annotated[UUID, typer.Option(help="Existing approved assessment UUID.")],
    input_file: Annotated[Path, typer.Option("--input", help="Local UTF-8 JSON Lines file.")],
    target: Annotated[
        str | None, typer.Option(help="Require records to match this host or HTTP(S) origin.")
    ] = None,
    authorized: Annotated[
        bool, typer.Option(help="Acknowledge authorization for this evidence import.")
    ] = False,
    dry_run: Annotated[
        bool, typer.Option(help="Validate records and show the outcome without writing.")
    ] = False,
) -> None:
    """Review supplied directory observations without contacting targets."""
    with (
        command_errors(ctx),
        operation(
            "import_directory",
            scope_db,
            assessment_id,
            enabled=authorized and not dry_run,
            protected=(input_file,),
        ) as attempt,
    ):
        if not authorized:
            raise ConfigurationError("Directory evidence import requires --authorized.")
        settings = command_settings(ctx)
        database = require_local_file(scope_db)
        with open_import_records(input_file, settings, MAX_DIRECTORY_RECORDS) as records:
            review = ScopeReview(
                database, read_only=dry_run, initialize=False, import_trace=attempt.trace
            )
            summary = review.import_directory_observations(
                assessment_id,
                records,
                target=target,
                dry_run=dry_run,
                workers=settings.evidence_workers,
                queue_size=settings.evidence_queue_size,
            )
        attempt.succeeded()
        _display_summary(summary, dry_run=dry_run)
    if summary.rejected:
        raise typer.Exit(2)


def _display_summary(summary: DirectoryImportSummary, *, dry_run: bool) -> None:
    console = Console()
    mode = "Dry run" if dry_run else "Import"
    console.print(f"{mode} of externally supplied directory observations.")
    console.print(f"Assessment {summary.assessment_id}, pinned revision {summary.scope_revision}")
    console.print("Sources: " + (", ".join(summary.sources) if summary.sources else "none"))
    totals = Table("Received", "Valid", "Duplicates", "Rejected")
    totals.add_row(
        str(summary.received),
        str(summary.accepted + summary.duplicates),
        str(summary.duplicates),
        str(summary.rejected),
    )
    console.print(totals)
    counts = Table("Reported classification", "Would store" if dry_run else "Stored")
    for classification in DIRECTORY_CLASSIFICATIONS:
        counts.add_row(classification, str(summary.classification_counts.get(classification, 0)))
    console.print(counts)
    if summary.rejection_reasons:
        reasons = Table("Rejection reason", "Records")
        for reason, count in sorted(summary.rejection_reasons.items()):
            reasons.add_row(reason, str(count))
        console.print(reasons)
