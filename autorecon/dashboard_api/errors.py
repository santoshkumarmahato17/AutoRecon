"""Public, redacted dashboard failures."""

from typing import Literal

DatabaseStatus = Literal["ready", "not_configured", "unavailable", "incompatible"]


class DashboardError(Exception):
    """A failure whose public message contains no request or database data."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


class DatabaseUnavailable(DashboardError):
    """The selected local database cannot currently be read."""

    def __init__(self, state: Literal["not_configured", "unavailable", "incompatible"]) -> None:
        messages = {
            "not_configured": "Choose a local assessment database when starting the API.",
            "unavailable": "The local assessment database is unavailable.",
            "incompatible": "The selected database has an unsupported format or schema.",
        }
        super().__init__(503, state, messages[state])
        self.state = state


def not_found(
    resource: Literal["assessment", "asset", "hostname", "scope_revision"],
) -> DashboardError:
    return DashboardError(404, f"{resource}_not_found", "The requested resource was not found.")
