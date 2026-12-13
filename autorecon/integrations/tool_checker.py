"""Inspect the availability and versions of local external tools."""

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from autorecon.core.exceptions import StorageError
from autorecon.utils.file_manager import resolve_local_path

ToolStatus = Literal["Available", "Missing", "Timed out", "Check failed", "Unrecognized"]

_PROJECTDISCOVERY_VERSION = r"^(?:\[INF\]\s+)?Current Version:\s+(v?\d[\w.+-]*)\s*$"
_TOOLS = (
    ("Subfinder", "subfinder", ("-version", "-duc", "-nc"), _PROJECTDISCOVERY_VERSION),
    ("ProjectDiscovery HTTPX", "httpx", ("-version", "-duc", "-nc"), _PROJECTDISCOVERY_VERSION),
    ("Nmap", "nmap", ("--version",), r"^Nmap version\s+(\d[\w.+-]*)"),
)
_CHILD_ENV_KEYS = {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE", "APPDATA"}


@dataclass(frozen=True)
class ToolResult:
    """Outcome of one executable version check."""

    name: str
    status: ToolStatus
    version: str | None = None


def check_tools(timeout: float = 5.0) -> list[ToolResult]:
    """Return version checks for Subfinder, ProjectDiscovery HTTPX, and Nmap."""
    return [_check_tool(*tool, timeout) for tool in _TOOLS]


def _check_tool(
    name: str, command: str, flags: tuple[str, ...], pattern: str, timeout: float
) -> ToolResult:
    executable = _find_on_path(command)
    if executable is None:
        return ToolResult(name, "Missing")
    try:
        path = resolve_local_path(Path(executable))
        if not path.is_file():
            return ToolResult(name, "Check failed")
        if os.name == "nt" and path.suffix.lower() != ".exe":
            return ToolResult(name, "Unrecognized")
        result = subprocess.run(
            [str(path), *flags],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env={key: value for key, value in os.environ.items() if key.upper() in _CHILD_ENV_KEYS},
            timeout=timeout,
            check=True,
        )
    except subprocess.TimeoutExpired:
        return ToolResult(name, "Timed out")
    except subprocess.CalledProcessError:
        return ToolResult(name, "Check failed")
    except (OSError, RuntimeError, StorageError):
        return ToolResult(name, "Check failed")

    version = re.search(pattern, f"{result.stdout}\n{result.stderr}", re.MULTILINE)
    if version is None:
        return ToolResult(name, "Unrecognized")
    return ToolResult(name, "Available", version.group(1))


def _find_on_path(command: str) -> str | None:
    """Search absolute PATH entries without implicitly searching the working directory."""
    for entry in os.get_exec_path():
        directory = Path(entry)
        if not directory.is_absolute():
            continue
        try:
            directory = resolve_local_path(directory)
        except StorageError:
            continue
        if executable := shutil.which(str(directory / command)):
            return executable
    return None
