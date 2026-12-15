"""Startup configuration for the local dashboard process."""

import re
from dataclasses import dataclass, field
from pathlib import Path

from autorecon.config import MonitoringSettings

HOST = "127.0.0.1"
DEFAULT_PORT = 8765
_LOCAL_ORIGIN = re.compile(r"http://127\.0\.0\.1:([1-9][0-9]{0,4})")


@dataclass(frozen=True)
class DashboardConfig:
    database: Path | None = None
    port: int = DEFAULT_PORT
    frontend_origin: str | None = None
    monitoring: MonitoringSettings = field(default_factory=MonitoringSettings)
    event_db: Path | None = None

    def __post_init__(self) -> None:
        if type(self.port) is not int or not 1 <= self.port <= 65_535:
            raise ValueError("Choose a local port between 1 and 65535.")
        if self.frontend_origin is not None:
            match = _LOCAL_ORIGIN.fullmatch(self.frontend_origin)
            if match is None or int(match[1]) > 65_535:
                raise ValueError("Use an exact frontend origin such as http://127.0.0.1:4172.")

    @property
    def authority(self) -> str:
        return HOST if self.port == 80 else f"{HOST}:{self.port}"
