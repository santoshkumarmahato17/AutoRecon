"""Load and validate application settings."""

import os
from collections.abc import Mapping
from pathlib import Path
from stat import S_ISREG
from typing import Annotated, Literal

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
)

from autorecon import __version__
from autorecon.core.exceptions import ConfigurationError, StorageError
from autorecon.models.hostnames import DEFAULT_MAX_ACCEPTED, MAX_HOSTNAME_ROWS
from autorecon.utils.evidence_concurrency import (
    DEFAULT_EVIDENCE_QUEUE,
    DEFAULT_EVIDENCE_WORKERS,
    MAX_EVIDENCE_QUEUE,
    MAX_EVIDENCE_WORKERS,
)
from autorecon.utils.evidence_file import DEFAULT_EVIDENCE_RECORD_BYTES, MAX_INPUT_BYTES
from autorecon.utils.file_manager import resolve_local_path

DEFAULT_CONFIG = Path("config/default.yaml")
MAX_CONFIG_BYTES = 64 * 1024
NonEmptyText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR"]


class MonitoringSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    notification_rejection_percent: int = Field(default=25, ge=1, le=100)
    notification_duplicate_count: int = Field(default=1, ge=1, le=100_000)
    notification_approval_days: int = Field(default=7, ge=1, le=90)
    notification_refresh_seconds: int = Field(default=60, ge=15, le=300)

    @field_validator(
        "notification_rejection_percent",
        "notification_duplicate_count",
        "notification_approval_days",
        "notification_refresh_seconds",
        mode="before",
    )
    @classmethod
    def reject_boolean_monitoring_limits(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("expected a number")
        return value


class Settings(MonitoringSettings):
    """Validated application defaults and overrides."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    app_name: NonEmptyText = "AutoRecon"
    app_version: NonEmptyText = __version__
    log_level: LogLevel = "INFO"
    default_timeout: float = Field(default=10.0, gt=0, allow_inf_nan=False)
    max_workers: int = Field(default=4, gt=0)
    per_host_concurrency: int = Field(default=1, gt=0)
    requests_per_second: float = Field(default=2.0, gt=0, allow_inf_nan=False)
    hostname_max_accepted: int = Field(default=DEFAULT_MAX_ACCEPTED, ge=1, le=MAX_HOSTNAME_ROWS)
    evidence_workers: int = Field(default=DEFAULT_EVIDENCE_WORKERS, ge=1, le=MAX_EVIDENCE_WORKERS)
    evidence_queue_size: int = Field(default=DEFAULT_EVIDENCE_QUEUE, ge=1, le=MAX_EVIDENCE_QUEUE)
    evidence_record_bytes: int = Field(
        default=DEFAULT_EVIDENCE_RECORD_BYTES, ge=1, le=MAX_INPUT_BYTES
    )
    evidence_batch_records: int = Field(default=MAX_HOSTNAME_ROWS, ge=1, le=MAX_HOSTNAME_ROWS)
    results_dir: Path = Path("results")
    logs_dir: Path = Path("logs")
    wordlist_path: Path = Path("wordlists/directories.txt")

    @field_validator(
        "default_timeout",
        "max_workers",
        "per_host_concurrency",
        "requests_per_second",
        "hostname_max_accepted",
        "evidence_workers",
        "evidence_queue_size",
        "evidence_record_bytes",
        "evidence_batch_records",
        mode="before",
    )
    @classmethod
    def reject_boolean_limits(cls, value: object) -> object:
        """Reject YAML booleans where a numeric limit is required."""
        if isinstance(value, bool):
            raise ValueError("expected a number")
        return value


def load_settings(
    config_path: Path | None = None,
    *,
    overrides: Mapping[str, object] | None = None,
    environ: Mapping[str, str] | None = None,
) -> Settings:
    """Apply CLI overrides over environment variables and YAML settings."""
    source_env = os.environ if environ is None else environ
    configured_path = source_env.get("AUTORECON_CONFIG")
    if config_path is not None:
        values = _read_yaml(config_path, required=True)
    elif configured_path is not None:
        if not configured_path.strip():
            raise ConfigurationError("AUTORECON_CONFIG must be a non-empty path.")
        values = _read_yaml(Path(configured_path), required=True)
    else:
        values = _read_yaml(DEFAULT_CONFIG, required=False)

    for name in Settings.model_fields:
        key = f"AUTORECON_{name.upper()}"
        if key in source_env:
            values[name] = source_env[key]
    if overrides is not None:
        values.update(overrides)

    for name in ("results_dir", "logs_dir", "wordlist_path"):
        if isinstance(values.get(name), str) and not values[name].strip():
            raise ConfigurationError(f"{name} must be a non-empty path.")
    if isinstance(values.get("log_level"), str):
        values["log_level"] = values["log_level"].strip().upper()

    try:
        settings = Settings.model_validate(values)
    except ValidationError as exc:
        invalid_fields = sorted(
            name
            for name in Settings.model_fields
            if any(error["loc"] == (name,) for error in exc.errors())
        )
        problems = ", ".join(invalid_fields)
        if any(error["type"] == "extra_forbidden" for error in exc.errors()):
            problems = ", ".join(filter(None, (problems, "unknown setting")))
        raise ConfigurationError(
            f"Invalid configuration ({problems}). Check the YAML, environment, or CLI options."
        ) from None
    if settings.per_host_concurrency > settings.max_workers:
        raise ConfigurationError("per_host_concurrency cannot exceed max_workers.")
    return settings


def _read_yaml(path: Path, *, required: bool) -> dict[str, object]:
    if path.suffix.lower() not in {".yaml", ".yml"}:
        raise ConfigurationError("Choose a local .yaml or .yml configuration file.")
    try:
        path = resolve_local_path(path)
        if not S_ISREG(path.stat().st_mode):
            raise ConfigurationError("The configuration path must point to a regular file.")
        with path.open("rb") as stream:
            data = stream.read(MAX_CONFIG_BYTES + 1)
        if len(data) > MAX_CONFIG_BYTES:
            raise ConfigurationError("The configuration file exceeds 64 KiB.")
        content = data.decode("utf-8")
    except FileNotFoundError:
        if not required:
            return {}
        raise ConfigurationError("The requested configuration file was not found.") from None
    except StorageError:
        raise ConfigurationError("Choose a readable local configuration file.") from None
    except (OSError, UnicodeError, ValueError):
        raise ConfigurationError("The configuration file could not be read.") from None
    try:
        values = yaml.safe_load(content)
    except yaml.YAMLError:
        raise ConfigurationError("The configuration file contains invalid YAML.") from None
    if values is None:
        return {}
    if not isinstance(values, dict) or any(not isinstance(key, str) for key in values):
        raise ConfigurationError("The configuration file must contain a mapping of setting names.")
    return values
