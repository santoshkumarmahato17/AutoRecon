"""Shared CLI options, settings, and error presentation."""

from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
from pathlib import Path
from traceback import walk_tb
from typing import Annotated
from uuid import UUID

import typer
from rich.console import Console
from rich.text import Text

from autorecon.config import Settings, load_settings
from autorecon.core.exceptions import (
    AuthorizationError,
    AutoReconError,
    ConfigurationError,
    ExternalToolError,
    ScopeViolationError,
    StorageError,
    TargetValidationError,
)
from autorecon.models.hostnames import validate_source_label
from autorecon.storage.scope_review import ScopeReview
from autorecon.utils.evidence_file import open_evidence_lines, require_local_file
from autorecon.utils.file_manager import validate_directory

ConfigOption = Annotated[str | None, typer.Option("--config", help="Use a local YAML file.")]
TimeoutOption = Annotated[
    float | None, typer.Option("--timeout", help="Override the timeout in seconds.")
]
WorkerOption = Annotated[
    int | None, typer.Option("--workers", min=1, help="Override the maximum worker count.")
]
OutputOption = Annotated[
    str | None, typer.Option("--output", "--output-dir", help="Override the results directory.")
]
UNAVAILABLE = 3


@dataclass(frozen=True)
class CLIOptions:
    """Options selected before the command name."""

    config: str | None = None
    timeout: float | None = None
    log_level: str | None = None
    debug: bool = False


def command_settings(
    ctx: typer.Context,
    *,
    config: str | None = None,
    timeout: float | None = None,
    workers: int | None = None,
    output: str | None = None,
    hostname_max_accepted: int | None = None,
) -> Settings:
    """Load settings once, giving command options precedence over root options."""
    options = ctx.ensure_object(CLIOptions)
    selected_config = options.config if config is None else config
    if selected_config is not None and not selected_config.strip():
        raise ConfigurationError("--config requires a local YAML file path.")
    candidates = {
        "log_level": options.log_level,
        "default_timeout": options.timeout if timeout is None else timeout,
        "max_workers": workers,
        "results_dir": output,
        "hostname_max_accepted": hostname_max_accepted,
    }
    return load_settings(
        Path(selected_config) if selected_config is not None else None,
        overrides={key: value for key, value in candidates.items() if value is not None},
    )


def open_import_records(
    path: Path, settings: Settings, max_records: int
) -> AbstractContextManager[Iterator[str]]:
    """Open a local evidence stream under both configured and workflow limits."""
    return open_evidence_lines(
        path,
        max_records=min(settings.evidence_batch_records, max_records),
        max_record_bytes=settings.evidence_record_bytes,
    )


def validate_output_directory(path: Path) -> None:
    """Validate an output path without creating directories or files."""
    try:
        validate_directory(path)
    except StorageError as exc:
        raise ConfigurationError(f"Invalid results directory. {exc}") from None


def prepare_evidence_import(
    parent: str,
    scope_db: Path | None,
    assessment_id: UUID | None,
    input_file: Path | None,
    *,
    authorized: bool,
    dry_run: bool,
    source: str,
) -> tuple[Path, UUID]:
    """Check local files and the pinned assessment without writing."""
    if not authorized or assessment_id is None or scope_db is None:
        raise ConfigurationError("Import requires --authorized, --assessment-id, and --scope-db.")
    if input_file is None and not dry_run:
        raise ConfigurationError("Choose a local evidence file with --input.")
    validate_source_label(source)
    database = require_local_file(scope_db)
    ScopeReview(database, read_only=True).validate_hostname_parent(
        assessment_id, parent, dry_run=dry_run
    )
    if input_file is not None and dry_run:
        require_local_file(input_file)
    return database, assessment_id


def unavailable(message: str) -> None:
    """Report an operation reserved for a later phase."""
    Console(stderr=True).print(Text(message, style="yellow"))
    raise typer.Exit(UNAVAILABLE)


@contextmanager
def command_errors(ctx: typer.Context) -> Iterator[None]:
    """Render safe errors and optional diagnostic locations."""
    try:
        yield
    except typer.Exit:
        raise
    except Exception as exc:
        if isinstance(exc, (ConfigurationError, TargetValidationError)):
            message, code = str(exc), 2
        elif isinstance(exc, ScopeViolationError):
            message, code = "The target is outside the approved assessment scope.", 1
        elif isinstance(exc, AuthorizationError):
            message, code = "Authorization or scope validation failed.", 1
        elif isinstance(exc, ExternalToolError):
            message, code = "A local tool check failed.", 1
        elif isinstance(exc, AutoReconError):
            message, code = str(exc), 1
        else:
            message, code = "An unexpected error occurred. Use --debug for diagnostic locations.", 1
        console = Console(stderr=True)
        console.print(Text(f"Error: {message}", style="bold red"))
        if ctx.ensure_object(CLIOptions).debug:
            console.print(Text(f"Diagnostic: {type(exc).__name__}", style="dim"))
            for frame, line in walk_tb(exc.__traceback__):
                name = Path(frame.f_code.co_filename).name
                console.print(Text(f"  {name}:{line} in {frame.f_code.co_name}", style="dim"))
        raise typer.Exit(code) from None
