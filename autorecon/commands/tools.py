"""Display local external tool availability."""

import typer
from rich.console import Console
from rich.table import Table

from autorecon.commands._common import ConfigOption, TimeoutOption, command_errors, command_settings
from autorecon.commands._events import Operation
from autorecon.integrations.tool_checker import check_tools

_INSTALLATION = {"Missing": "Absent", "Unrecognized": "Unverified"}


def tools(ctx: typer.Context, config: ConfigOption = None, timeout: TimeoutOption = None) -> None:
    """Check installed tools by running their local version commands."""
    with command_errors(ctx):
        settings = command_settings(ctx, config=config, timeout=timeout)
        console = Console()
        with console.status("Checking local tool versions..."):
            results = check_tools(settings.default_timeout)
        if any(result.status != "Available" for result in results):
            Operation("dependency", None, None, True).record("warning", "compatibility")
        table = Table("Tool", "Availability", "Version", "Installation", title="Local tools")
        for result in results:
            installed = _INSTALLATION.get(result.status, "Present")
            table.add_row(result.name, result.status, result.version or "-", installed)
        console.print(table)
        console.print(
            "ProjectDiscovery HTTPX is a separate executable from the Python httpx package."
        )
