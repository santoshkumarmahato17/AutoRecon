"""Local database verification, migration, backup, and recovery commands."""

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from autorecon.commands._common import command_errors
from autorecon.commands._events import operation
from autorecon.storage.database import (
    backup_database,
    database_status,
    migrate_database,
    restore_database,
    verify_database,
)

app = typer.Typer(help="Manage a local AutoRecon database.", no_args_is_help=True)
DatabasePath = Annotated[Path, typer.Option(help="Local AutoRecon database.")]


@app.command()
def status(ctx: typer.Context, scope_db: DatabasePath) -> None:
    """Show compatible schema version and migration status without writing."""
    with command_errors(ctx):
        result = database_status(scope_db)
        Console().print(f"Database schema version {result.version} of {result.latest_version}.")
        if result.version != result.latest_version:
            Console().print("Migration available. Run db migrate explicitly.")


@app.command()
def verify(ctx: typer.Context, scope_db: DatabasePath) -> None:
    """Check SQLite integrity, foreign keys, and assessment associations read-only."""
    with command_errors(ctx), operation("verify_database", scope_db):
        result = verify_database(scope_db)
        Console().print(f"Database verification passed for schema version {result.version}.")


@app.command()
def migrate(ctx: typer.Context, scope_db: DatabasePath) -> None:
    """Apply the supported additive schema migrations in a transaction."""
    with command_errors(ctx), operation("migrate", scope_db):
        result = migrate_database(scope_db)
        Console().print(f"Database is at schema version {result.version}.")


@app.command()
def backup(
    ctx: typer.Context,
    scope_db: DatabasePath,
    destination: Annotated[Path, typer.Option(help="New local path for the verified backup.")],
) -> None:
    """Write a verified SQLite snapshot to a new local file."""
    with command_errors(ctx), operation("backup", scope_db, protected=(destination,)):
        result = backup_database(scope_db, destination)
        Console().print(f"Created a verified backup at schema version {result.version}.")


@app.command()
def restore(
    ctx: typer.Context,
    scope_db: DatabasePath,
    backup: Annotated[Path, typer.Option(help="Existing local SQLite backup file.")],
    confirm: Annotated[
        bool, typer.Option("--confirm", help="Explicitly authorize replacing an existing database.")
    ] = False,
) -> None:
    """Restore a verified backup and retain a recovery snapshot before replacement."""
    with command_errors(ctx), operation("restore", scope_db, protected=(backup,)):
        previous = restore_database(backup, scope_db, confirm=confirm)
        console = Console()
        console.print("Database restored and verified.")
        if previous is not None:
            console.print(f"Pre-restore backup beside the destination: {previous.name}")
