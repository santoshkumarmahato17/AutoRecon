"""Create and validate local assessment directories."""

import ctypes
import os
from datetime import UTC, datetime
from pathlib import Path
from stat import S_ISDIR
from tempfile import TemporaryFile, mkdtemp

from autorecon.core.exceptions import StorageError


def _windows_remote_drive(path: Path) -> bool:
    if os.name != "nt":
        return False
    root = path.absolute().anchor
    return ctypes.windll.kernel32.GetDriveTypeW(root.rstrip("\\") + "\\") == 4


def resolve_local_path(path: Path) -> Path:
    """Resolve a filesystem path and reject network and device namespaces."""
    try:
        path = path.expanduser()
        if str(path).startswith(("\\\\", "//")) or _windows_remote_drive(path):
            raise StorageError("Expected a local filesystem path.")
        resolved = path.resolve()
        if str(resolved).startswith(("\\\\", "//")) or _windows_remote_drive(resolved):
            raise StorageError("Expected a local filesystem path.")
        return resolved
    except (OSError, RuntimeError, ValueError) as exc:
        raise StorageError("Could not resolve the requested local path.") from exc


def validate_directory(path: Path) -> Path:
    """Validate an existing directory or a directory that could be created later."""
    directory = resolve_local_path(path)
    for candidate in (directory, *directory.parents):
        try:
            mode = candidate.stat().st_mode
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise StorageError("Could not access the requested directory.") from exc
        if not S_ISDIR(mode):
            raise StorageError("Expected a directory path, but a path component is a file.")
        return directory
    raise StorageError("The requested directory has no accessible parent.")


def resolve_child(root: Path, relative: Path) -> Path:
    """Resolve a relative path that must stay below its configured root."""
    if relative.anchor or ".." in relative.parts:
        raise StorageError("Expected a relative path within the configured directory.")
    root = resolve_local_path(root)
    candidate = resolve_local_path(root / relative)
    if candidate == root or not candidate.is_relative_to(root):
        raise StorageError("The requested path must stay within the configured directory.")
    return candidate


def ensure_writable_directory(path: Path) -> Path:
    """Create a directory if needed and verify that it accepts writes."""
    try:
        directory = resolve_local_path(path)
        directory.mkdir(parents=True, exist_ok=True)
        with TemporaryFile(dir=directory):
            pass
    except (OSError, RuntimeError, ValueError) as exc:
        raise StorageError("Could not create or write to the requested directory.") from exc
    return directory


def create_scan_directory(results_dir: Path) -> Path:
    """Reserve a unique result directory with a UTC date prefix."""
    root = ensure_writable_directory(results_dir)
    prefix = datetime.now(UTC).strftime("scan_%Y%m%d_")
    try:
        return Path(mkdtemp(dir=root, prefix=prefix))
    except OSError as exc:
        raise StorageError("Could not create a unique result directory.") from exc
