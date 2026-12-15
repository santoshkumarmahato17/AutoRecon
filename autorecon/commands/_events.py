"""Connect trusted CLI operations to the optional shared journal."""

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import UUID, uuid4

import typer

from autorecon.core.exceptions import AuthorizationError, ConfigurationError, StorageError
from autorecon.storage.events import EventJournal, Outcome, event_path, scope_key
from autorecon.storage.import_history import ImportTrace


def reason_code(exc: BaseException) -> str:
    if isinstance(exc, AuthorizationError):
        return "authorization"
    if isinstance(exc, ConfigurationError):
        return "configuration"
    if isinstance(exc, (StorageError, OSError)):
        return "storage"
    return "unexpected"


class Operation:
    def __init__(self, name: str, database: Path | None, assessment: UUID | None, enabled: bool):
        self.name = name
        self.assessment = assessment if database is not None else None
        self.related: UUID | None = None
        self.path = event_path() if enabled else None
        self.trace = ImportTrace() if self.path and name.startswith("import_") else None
        self.database = database
        self.attempt = uuid4()
        self.warned = False
        self.finished = False
        self.protected: tuple[Path, ...] = ()

    def record(self, outcome: Outcome, reason: str | None = None) -> None:
        if self.path is None:
            return
        try:
            store = EventJournal(self.path, self.database)
            for path in self.protected:
                EventJournal(self.path, path)
            related = (
                self.trace.batch_id
                if self.trace and outcome in ("succeeded", "replayed")
                else self.related
            )
            store.record(
                self.attempt,
                self.name,
                outcome,
                binding=scope_key(self.database),
                assessment=self.assessment,
                related=related,
                reason=reason,
            )
        except Exception:
            if not self.warned:
                typer.echo(
                    "Warning: the shared event journal could not record the operation.", err=True
                )
                self.warned = True

    def succeeded(self) -> None:
        if not self.finished:
            self.record("replayed" if self.trace and self.trace.replayed else "succeeded")
            self.finished = True


@contextmanager
def operation(
    name: str,
    database: Path | None = None,
    assessment: UUID | None = None,
    *,
    enabled: bool = True,
    protected: tuple[Path, ...] = (),
) -> Iterator[Operation]:
    event = Operation(name, database, assessment, enabled)
    event.protected = protected
    event.record("started")
    try:
        yield event
    except BaseException as exc:
        if not event.finished:
            event.record("failed", reason_code(exc))
            if event.trace and event.trace.rolled_back:
                event.record("rolled_back", reason_code(exc))
        raise
    else:
        event.succeeded()
