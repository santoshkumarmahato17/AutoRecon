"""Inspect supported formats and normalize previously captured tool evidence."""

import json
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated
from uuid import UUID

import typer

from autorecon.commands._common import command_errors
from autorecon.commands._events import operation
from autorecon.core.exceptions import ConfigurationError
from autorecon.integrations.supplied_tools import (
    adapter_status,
    normalize_capture,
    preflight_capture_targets,
)
from autorecon.storage.scope_review import ScopeReview
from autorecon.utils.evidence_file import require_local_file

app = typer.Typer(
    help="Inspect and normalize already collected tool evidence.", no_args_is_help=True
)


class Adapter(StrEnum):
    NMAP = "nmap"
    SUBFINDER = "subfinder"
    HTTPX = "httpx"


@app.command()
def status() -> None:
    """Inspect local PATH candidates without starting any tools."""
    typer.echo(json.dumps(adapter_status(), indent=2))


@app.command()
def preflight(
    ctx: typer.Context,
    tool: Adapter,
    target: Annotated[
        list[str], typer.Option("--target", help="Individual evidence target. Repeat as needed.")
    ],
    scope_db: Annotated[Path, typer.Option(help="Existing assessment database.")],
    assessment_id: Annotated[UUID, typer.Option(help="Approved assessment ID.")],
    expected_revision: Annotated[
        int | None, typer.Option(min=1, help="Require this pinned scope revision.")
    ] = None,
    authorized: Annotated[
        bool, typer.Option(help="Acknowledge approval for the evidence preflight.")
    ] = False,
) -> None:
    """Validate explicit offline intake targets without starting tools or writing evidence."""
    with command_errors(ctx):
        if not authorized:
            raise ConfigurationError("Tool evidence preflight requires --authorized.")
        store = ScopeReview(require_local_file(scope_db), read_only=True, initialize=False)
        revision, count = preflight_capture_targets(
            tool.value, store, assessment_id, target, expected_revision=expected_revision
        )
        typer.echo(
            json.dumps(
                {
                    "mode": "offline_evidence_preflight",
                    "tool": tool.value,
                    "assessment_id": str(assessment_id),
                    "scope_revision": revision,
                    "validated_targets": count,
                }
            )
        )


@app.command()
def normalize(
    ctx: typer.Context,
    tool: Adapter,
    input_file: Annotated[Path, typer.Option("--input", help="Local captured tool output.")],
    scope_db: Annotated[Path, typer.Option(help="Existing assessment database.")],
    assessment_id: Annotated[UUID, typer.Option(help="Approved assessment ID.")],
    observed_at: Annotated[str, typer.Option(help="Recorded ISO capture timestamp with timezone.")],
    parent: Annotated[
        str | None, typer.Option(help="Approved root for hostname or HTTP evidence.")
    ] = None,
    authorized: Annotated[
        bool, typer.Option(help="Acknowledge approval for this operation.")
    ] = False,
    dry_run: Annotated[
        bool, typer.Option(help="Validate the inputs and print a count and digest.")
    ] = False,
) -> None:
    """Write normalized output to stdout for the existing offline evidence importers."""
    with (
        command_errors(ctx),
        operation(
            "normalize_tool_evidence",
            scope_db,
            assessment_id,
            enabled=authorized and not dry_run,
            protected=(input_file,),
        ),
    ):
        if not authorized:
            raise ConfigurationError("Tool evidence normalization requires --authorized.")
        try:
            stamp = datetime.fromisoformat(observed_at)
        except ValueError:
            raise ConfigurationError("Use an ISO timestamp with a timezone.") from None
        store = ScopeReview(require_local_file(scope_db), read_only=True, initialize=False)
        result = normalize_capture(
            tool.value, input_file, store, assessment_id, stamp, parent=parent
        )
        summary = {
            "tool": result.tool,
            "tool_version": result.version,
            "assessment_id": str(result.assessment_id),
            "scope_revision": result.revision,
            "source_sha256": result.digest,
            "source": result.source,
            "observed_at": stamp.isoformat(),
            "records": len(result.records),
        }
        if dry_run:
            typer.echo(json.dumps(summary))
        else:
            typer.echo(json.dumps(summary), err=True)
            for record in result.records:
                typer.echo(record)
