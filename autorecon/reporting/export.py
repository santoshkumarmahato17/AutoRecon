"""Publish and verify local report bundles without touching assessment storage."""

import json
from base64 import b64encode
from datetime import UTC, datetime
from enum import StrEnum
from hashlib import sha256
from pathlib import Path
from re import fullmatch
from tempfile import mkdtemp

from autorecon import __version__
from autorecon.core.exceptions import ConfigurationError, StorageError
from autorecon.reporting.render import (
    CSV_FILES,
    REPORT_TITLES,
    render_csv,
    render_html,
    render_intelligence_csv,
    render_pdf,
)
from autorecon.reporting.snapshot import REPORT_VERSION
from autorecon.utils.file_manager import resolve_local_path

_MANIFEST = "manifest.json"
_MAX_MANIFEST = 4 * 1024 * 1024
_MAX_ARTIFACT = 256 * 1024 * 1024
_MAX_INTELLIGENCE_ARTIFACT = 4 * 1024 * 1024
_MAX_INTELLIGENCE_SNAPSHOT = 2 * 1024 * 1024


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


_CONTENT_TYPES = {
    ExportFormat.JSON: "application/json",
    ExportFormat.CSV: "text/csv",
    ExportFormat.HTML: "text/html",
    ExportFormat.PDF: "application/pdf",
}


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
    resolved = resolve_local_path(path)
    if not resolved.is_dir():
        raise ConfigurationError("Choose an existing local directory.")
    return resolved


def _names(format_: ExportFormat) -> set[str]:
    if format_ == ExportFormat.ALL:
        return {"report.json", "report.html", "report.pdf", *CSV_FILES}
    if format_ == ExportFormat.CSV:
        return set(CSV_FILES)
    return {f"report.{format_.value}"}


def intelligence_metadata(snapshot: dict, *, generated_at: datetime | None = None) -> dict:
    """Identify an advanced report by the canonical bytes of its captured snapshot."""
    parameters = snapshot["report"]
    assessment = snapshot["assessment"]
    report_type = parameters["report_type"]
    if report_type not in REPORT_TITLES:
        raise ConfigurationError("Choose a supported report type.")
    captured = canonical_bytes(snapshot)
    if len(captured) > _MAX_INTELLIGENCE_SNAPSHOT:
        raise StorageError("The report snapshot exceeds the supported size.")
    digest = sha256(captured).hexdigest()
    return {
        "report_id": f"report-{digest[:24]}",
        "report_type": report_type,
        "generated_at": (generated_at or datetime.now(UTC)).isoformat(),
        "software_version": __version__,
        "report_schema_version": snapshot["report_schema_version"],
        "assessment_id": assessment["assessment_id"],
        "assessment_status": assessment["state"],
        "scope_id": assessment["scope_id"],
        "scope_revision": assessment["scope_revision"],
        "comparison_assessment_id": parameters.get("comparison"),
        "comparison_scope_id": parameters.get("comparison_scope_id"),
        "comparison_scope_revision": parameters.get("comparison_scope_revision"),
        "reporting_period": {"start": parameters.get("start"), "end": parameters.get("end")},
        "report_parameters": parameters,
        "classification": None,
        "data_sources": parameters.get("data_sources", []),
        "evidence_counts": snapshot["executive_summary"]["evidence_counts"],
        "import_batch_ids": [item["batch_id"] for item in snapshot["imports"]],
        "snapshot_sha256": digest,
    }


def build_intelligence_artifact(snapshot: dict, format_: ExportFormat) -> dict:
    """Render an advanced report and companion digest metadata in memory."""
    if format_ not in _CONTENT_TYPES:
        raise ConfigurationError("Choose JSON, CSV, HTML, or PDF for an advanced report.")
    metadata = intelligence_metadata(snapshot) | {"export_format": format_.value}
    if format_ == ExportFormat.JSON:
        contents = _pretty_json({"metadata": metadata, "snapshot": snapshot})
    else:
        render = {
            ExportFormat.CSV: render_intelligence_csv,
            ExportFormat.HTML: render_html,
            ExportFormat.PDF: render_pdf,
        }[format_]
        contents = render(snapshot, metadata)
    if len(contents) > _MAX_INTELLIGENCE_ARTIFACT:
        raise StorageError("The rendered report exceeds the supported size.")
    filename = f"report.{format_.value}"
    return {
        "metadata": metadata,
        "filename": filename,
        "content_type": _CONTENT_TYPES[format_],
        "content_base64": b64encode(contents).decode("ascii"),
        "artifact_sha256": {filename: sha256(contents).hexdigest()},
    }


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
        format_ = ExportFormat(metadata["export_format"])
        snapshot_hash = metadata["snapshot_sha256"]
        advanced = "report_type" in metadata
        if advanced:
            if (
                metadata["report_type"] not in REPORT_TITLES
                or format_ not in _CONTENT_TYPES
                or not _hash(snapshot_hash)
                or metadata["report_id"] != f"report-{snapshot_hash[:24]}"
            ):
                raise ValueError("Invalid advanced report manifest.")
            expected = {f"report.{format_.value}"}
        else:
            expected = _names(format_)
        if (
            metadata["report_schema_version"] != REPORT_VERSION
            or set(hashes) != expected
            or not _hash(snapshot_hash)
        ):
            raise ValueError("Invalid report manifest.")
        for name in sorted(expected):
            path = _report_file(folder, name)
            if advanced and path.stat().st_size > _MAX_INTELLIGENCE_ARTIFACT:
                raise ValueError("Report file exceeds verification limit.")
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
