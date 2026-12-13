"""Publish and verify local report bundles without touching assessment storage."""

import json
from datetime import UTC, datetime
from enum import StrEnum
from hashlib import sha256
from pathlib import Path
from re import fullmatch
from tempfile import mkdtemp

from autorecon import __version__
from autorecon.core.exceptions import ConfigurationError, StorageError
from autorecon.reporting.render import CSV_FILES, render_csv, render_html, render_pdf
from autorecon.reporting.snapshot import REPORT_VERSION
from autorecon.storage.database import _check_local_drive
from autorecon.utils.file_manager import resolve_local_path

_MANIFEST = "manifest.json"
_MAX_MANIFEST = 4 * 1024 * 1024
_MAX_ARTIFACT = 256 * 1024 * 1024


class ExportFormat(StrEnum):
    ALL = "all"
    HTML = "html"
    PDF = "pdf"
    JSON = "json"
    CSV = "csv"


class Classification(StrEnum):
    PUBLIC = "Public"
    INTERNAL = "Internal"
    CONFIDENTIAL = "Confidential"
    RESTRICTED = "Restricted"


def canonical_bytes(value: object) -> bytes:
    """Encode the report snapshot deterministically for its content digest."""
    return json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _pretty_json(value: object) -> bytes:
    return (json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode("utf-8")


def _directory(path: Path) -> Path:
    path = path.expanduser()
    if len(path.drive) == 2:
        _check_local_drive(path)
    resolved = resolve_local_path(path)
    _check_local_drive(resolved)
    if not resolved.is_dir():
        raise ConfigurationError("Choose an existing local directory.")
    return resolved


def _names(format_: ExportFormat) -> set[str]:
    if format_ == ExportFormat.ALL:
        return {"report.json", "report.html", "report.pdf", *CSV_FILES}
    if format_ == ExportFormat.CSV:
        return set(CSV_FILES)
    return {f"report.{format_.value}"}


def write_report(
    snapshot: dict,
    output: Path,
    format_: ExportFormat,
    *,
    classification: Classification | None = None,
) -> Path:
    """Write a uniquely named bundle and publish its manifest last."""
    root = _directory(output)
    metadata = {
        "generated_at": datetime.now(UTC).isoformat(),
        "software_version": __version__,
        "export_format": format_.value,
        "classification": classification.value if classification else None,
        "report_schema_version": REPORT_VERSION,
        "assessment_id": snapshot["assessment"]["assessment_id"],
        "scope_revision": snapshot["assessment"]["scope_revision"],
        "evidence_counts": snapshot["executive_summary"]["evidence_counts"],
        "import_batch_ids": [item["batch_id"] for item in snapshot["imports"]],
        "snapshot_sha256": sha256(canonical_bytes(snapshot)).hexdigest(),
    }
    names = _names(format_)
    folder = None
    completed = False
    try:
        folder = Path(mkdtemp(prefix="autorecon-report-", dir=root))
        hashes = {}
        files = render_csv(snapshot) if "assessment.csv" in names else {}
        for name in sorted(names):
            if name == "report.html":
                contents = render_html(snapshot, metadata)
            elif name == "report.pdf":
                contents = render_pdf(snapshot, metadata)
            elif name == "report.json":
                contents = _pretty_json({"metadata": metadata, "snapshot": snapshot})
            else:
                contents = files[name]
            if len(contents) > _MAX_ARTIFACT:
                raise StorageError("A rendered report file exceeds the supported size.")
            with (folder / name).open("xb") as stream:
                stream.write(contents)
            hashes[name] = sha256(contents).hexdigest()
        manifest = _pretty_json({"metadata": metadata, "artifact_sha256": hashes})
        if len(manifest) > _MAX_MANIFEST:
            raise StorageError("The report manifest exceeds the supported size.")
        with (folder / _MANIFEST).open("xb") as stream:
            stream.write(manifest)
        completed = True
        return folder
    except OSError:
        raise StorageError("Could not write the local report bundle.") from None
    finally:
        if folder is not None and not completed:
            for name in names | {_MANIFEST}:
                (folder / name).unlink(missing_ok=True)
            folder.rmdir()


def _report_file(folder: Path, name: str) -> Path:
    path = folder / name
    if path.is_symlink() or not path.is_file() or path.resolve().parent != folder:
        raise ValueError("Missing or invalid report file.")
    if path.stat().st_size > _MAX_ARTIFACT:
        raise ValueError("Report file exceeds verification limit.")
    return path


def _hash(value: object) -> bool:
    return isinstance(value, str) and fullmatch(r"[0-9a-f]{64}", value) is not None


def verify_report(directory: Path) -> str:
    """Verify local artifacts and, when present, the JSON snapshot digest."""
    folder = _directory(directory)
    try:
        with _report_file(folder, _MANIFEST).open("rb") as stream:
            data = stream.read(_MAX_MANIFEST + 1)
        if len(data) > _MAX_MANIFEST:
            raise ValueError("Report manifest exceeds verification limit.")
        manifest = json.loads(data)
        metadata = manifest["metadata"]
        hashes = manifest["artifact_sha256"]
        expected = _names(ExportFormat(metadata["export_format"]))
        snapshot_hash = metadata["snapshot_sha256"]
        if (
            metadata["report_schema_version"] != REPORT_VERSION
            or set(hashes) != expected
            or not _hash(snapshot_hash)
        ):
            raise ValueError("Invalid report manifest.")
        for name in sorted(expected):
            path = _report_file(folder, name)
            with path.open("rb") as stream:
                digest = sha256()
                while chunk := stream.read(65536):
                    digest.update(chunk)
            if digest.hexdigest() != hashes[name]:
                raise ValueError("Report artifact digest mismatch.")
            if name == "report.json":
                with path.open("rb") as stream:
                    bundle = json.load(stream)
                if (
                    bundle["metadata"] != metadata
                    or sha256(canonical_bytes(bundle["snapshot"])).hexdigest() != snapshot_hash
                ):
                    raise ValueError("Report snapshot digest mismatch.")
        return snapshot_hash
    except (KeyError, TypeError, ValueError, OSError, RecursionError):
        raise StorageError("Report verification failed.") from None
