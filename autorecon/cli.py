"""Compose the AutoRecon command-line application."""

from typing import Annotated

import typer
from rich.console import Console
from typer.core import TyperGroup

from autorecon import __version__
from autorecon.banner import show_startup
from autorecon.commands import (
    assessment_history,
    config,
    database,
    directories,
    notifications,
    ports,
    preflight,
    records,
    reports,
    tool_evidence,
)
from autorecon.commands._common import (
    CLIOptions,
    ConfigOption,
    TimeoutOption,
    command_errors,
    command_settings,
    validate_output_directory,
)
from autorecon.commands._events import operation
from autorecon.commands.hosts import hosts
from autorecon.commands.subdomains import subdomains
from autorecon.commands.tools import tools
from autorecon.core.logger import configure_logging
from autorecon.utils.file_manager import ensure_writable_directory, validate_directory

app = typer.Typer(
    help="AutoRecon command-line interface for local configuration and assessment preflight.",
    add_completion=False,
    pretty_exceptions_enable=False,
)
app.command("scan")(preflight.scan)
app.command("subdomains")(subdomains)
app.command("hosts")(hosts)
app.add_typer(ports.app, name="ports")
app.add_typer(directories.app, name="directories")
app.command("tools")(tools)
app.add_typer(config.app, name="config")
assessment_history.register(database.app)
app.add_typer(database.app, name="db")
app.command("history")(records.history)
app.add_typer(reports.app, name="report")
app.add_typer(notifications.app, name="notifications")
app.add_typer(tool_evidence.app, name="tool-evidence")


@app.command()
def version() -> None:
    """Show the installed application version."""
    typer.echo(f"AutoRecon {__version__}")


def _version_option(value: bool) -> None:
    if value:
        version()
        raise typer.Exit()


@app.callback(invoke_without_command=True)
def startup(
    ctx: typer.Context,
    config_file: ConfigOption = None,
    timeout: TimeoutOption = None,
    log_level: Annotated[
        str | None, typer.Option("--log-level", help="Override the application log level.")
    ] = None,
    debug: Annotated[
        bool, typer.Option("--debug", help="Show error categories and code locations.")
    ] = False,
    version_option: Annotated[
        bool,
        typer.Option(
            "--version", is_eager=True, callback=_version_option, help="Show the version."
        ),
    ] = False,
) -> None:
    """Show the startup screen or hand off to the requested command."""
    ctx.obj = CLIOptions(config=config_file, timeout=timeout, log_level=log_level, debug=debug)
    if ctx.invoked_subcommand is not None:
        return
    with command_errors(ctx), operation("startup"):
        settings = command_settings(ctx)
        validate_output_directory(settings.results_dir)
        logs_dir = validate_directory(settings.logs_dir)
        logger = configure_logging(logs_dir, settings.log_level)
        ensure_writable_directory(settings.results_dir)
        logger.debug("Application environment initialized.")
        group = ctx.command
        commands: list[tuple[str, str]] = []
        if isinstance(group, TyperGroup):
            for name in group.list_commands(ctx):
                command = group.get_command(ctx, name)
                if command is not None:
                    commands.append((name, command.get_short_help_str(limit=72)))
        show_startup(Console(), commands)
