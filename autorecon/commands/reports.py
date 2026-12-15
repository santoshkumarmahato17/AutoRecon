"""Generate and verify local AutoRecon assessment reports."""

from pathlib import Path
from typing import Annotated
from uuid import UUID

import typer

from autorecon.commands import records
from autorecon.commands._common import command_errors
from autorecon.commands._events import operation
from autorecon.core.exceptions import ConfigurationError
from autorecon.reporting.export import Classification, ExportFormat, verify_report, write_report
from autorecon.reporting.snapshot import collect_report

app = typer.Typer(
    help="Generate or verify offline assessment reports.", invoke_without_command=True
)
ScopeDB = Annotated[Path, typer.Option("--scope-db", help="Existing local scope database.")]
AssessmentID = Annotated[UUID, typer.Option("--assessment-id", help="Assessment UUID.")]
OperatorID = Annotated[UUID, typer.Option("--operator-id", help="Recorded scope operator UUID.")]
Authorization = Annotated[
    bool, typer.Option("--authorized", help="Acknowledge local authorization.")
]


@app.callback()
def legacy_report(
    ctx: typer.Context,
    scan_id: Annotated[str | None, typer.Option("--scan-id")] = None,
    format_: Annotated[
        records.ReportFormat | None,
        typer.Option("--format", case_sensitive=False, help="Legacy report format."),
    ] = None,
) -> None:
    with command_errors(ctx):
        if ctx.invoked_subcommand is not None:
            if scan_id is not None or format_ is not None:
                raise ConfigurationError("Place report generation options after 'report generate'.")
            return
        if scan_id is None:
            raise ConfigurationError("Missing --scan-id. Use 'report generate' for an assessment.")
        records.report(ctx, scan_id, format_ or records.ReportFormat.HTML)


@app.command()
def generate(
    ctx: typer.Context,
    scope_db: ScopeDB,
    assessment_id: AssessmentID,
    operator_id: OperatorID,
    output_dir: Annotated[Path, typer.Option(help="Existing local output directory.")],
    format_: Annotated[
        ExportFormat, typer.Option("--format", case_sensitive=False)
    ] = ExportFormat.ALL,
    classification: Annotated[
        Classification | None,
        typer.Option(case_sensitive=False, help="Cover classification label."),
    ] = None,
    authorized: Authorization = False,
) -> None:
    """Write a unique report bundle for one owned assessment."""
    with (
        command_errors(ctx),
        operation(
            "generate_report",
            scope_db,
            assessment_id,
            enabled=authorized,
        ),
    ):
        snapshot = collect_report(scope_db, assessment_id, operator_id, acknowledged=authorized)
        folder = write_report(snapshot, output_dir, format_, classification=classification)
        typer.echo(f"Report bundle created: {folder.name}")


@app.command()
def preview(
    ctx: typer.Context,
    scope_db: ScopeDB,
    assessment_id: AssessmentID,
    operator_id: OperatorID,
    authorized: Authorization = False,
) -> None:
    """Show coverage and classification without writing a report."""
    with command_errors(ctx):
        snapshot = collect_report(scope_db, assessment_id, operator_id, acknowledged=authorized)
        assessment = snapshot["assessment"]
        summary = snapshot["executive_summary"]
        typer.echo(f"Assessment {assessment_id} ({assessment['state']})")
        typer.echo(f"Pinned scope revision {assessment['scope_revision']}")
        for name, count in summary["evidence_counts"].items():
            typer.echo(f"{name}: {count}")
        typer.echo("Vulnerability severity: Unclassified")


@app.command()
def verify(
    ctx: typer.Context,
    report_dir: Annotated[Path, typer.Option(help="Local report bundle directory.")],
) -> None:
    """Verify a previously generated report against its local manifest."""
    with command_errors(ctx), operation("verify_report", protected=(report_dir,)):
        digest = verify_report(report_dir)
        typer.echo(f"Report integrity verified. Snapshot SHA-256 {digest}")
