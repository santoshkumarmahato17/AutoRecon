"""Display and validate effective local configuration."""

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from autorecon.commands._common import (
    ConfigOption,
    OutputOption,
    TimeoutOption,
    WorkerOption,
    command_errors,
    command_settings,
    validate_output_directory,
)
from autorecon.commands._events import operation
from autorecon.config import Settings
from autorecon.core.exceptions import ConfigurationError, StorageError
from autorecon.utils.file_manager import validate_directory

app = typer.Typer(
    help="Inspect effective configuration or validate a YAML file.", no_args_is_help=True
)
_PUBLIC_FIELDS = frozenset(
    {
        "log_level",
        "default_timeout",
        "max_workers",
        "per_host_concurrency",
        "requests_per_second",
        "hostname_max_accepted",
        "evidence_workers",
        "evidence_queue_size",
        "evidence_record_bytes",
        "evidence_batch_records",
        "notification_rejection_percent",
        "notification_duplicate_count",
        "notification_approval_days",
        "notification_refresh_seconds",
    }
)


@app.command()
def show(
    ctx: typer.Context,
    config: ConfigOption = None,
    timeout: TimeoutOption = None,
    workers: WorkerOption = None,
    output: OutputOption = None,
) -> None:
    """Show effective settings with custom text and paths redacted."""
    with command_errors(ctx):
        settings = command_settings(
            ctx, config=config, timeout=timeout, workers=workers, output=output
        )
        defaults = Settings().model_dump()
        table = Table("Setting", "Effective value", title="AutoRecon configuration")
        for name, value in settings.model_dump().items():
            visible = name in _PUBLIC_FIELDS or value == defaults[name]
            table.add_row(name, Text(str(value) if visible else "[redacted]"))
        Console().print(table)


@app.command()
def validate(
    ctx: typer.Context,
    config: ConfigOption = None,
    timeout: TimeoutOption = None,
    workers: WorkerOption = None,
    output: OutputOption = None,
) -> None:
    """Validate settings and output paths without writing any files."""
    with command_errors(ctx), operation("configuration"):
        settings = command_settings(
            ctx, config=config, timeout=timeout, workers=workers, output=output
        )
        validate_output_directory(settings.results_dir)
        try:
            validate_directory(settings.logs_dir)
        except StorageError as exc:
            raise ConfigurationError(f"Invalid logs directory. {exc}") from None
        Console().print("[green]Configuration is valid.[/green]")
