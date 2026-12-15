"""Normalize bounded, previously collected tool evidence without process execution."""

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from ipaddress import ip_address
from os import fstat
from pathlib import Path
from stat import S_ISREG
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID
from xml.etree import ElementTree

from autorecon.core.exceptions import ConfigurationError, ScopeViolationError
from autorecon.core.scope import ScopePolicy, canonical_domain, canonical_host
from autorecon.integrations.tool_checker import _find_on_path
from autorecon.models.http_observations import HTTPObservation
from autorecon.models.port_observations import PORT_STATES, PortObservation
from autorecon.modules.hosts.service import review_http_observation
from autorecon.storage.scope_review import ScopeReview, ScopeRevision
from autorecon.utils.evidence_file import MAX_INPUT_BYTES, require_local_file

Tool = Literal["nmap", "subfinder", "httpx"]
MAX_RECORDS = 1_000
MAX_PREFLIGHT_TARGETS = 32
TOOLS = {
    "nmap": ("Nmap", "Structured XML with explicit TCP port states"),
    "subfinder": ("Subfinder", "Hostname text or JSON Lines"),
    "httpx": ("ProjectDiscovery HTTPX", "JSON Lines with address provenance"),
}
_VERSION = re.compile(r"v?[0-9]{1,3}(?:\.[0-9]{1,3}){1,2}")


@dataclass(frozen=True)
class CapturedEvidence:
    tool: Tool
    assessment_id: UUID
    revision: int
    digest: str
    version: str | None
    records: tuple[str, ...]

    @property
    def source(self) -> str:
        return f"{self.tool}-{self.digest[:24]}"


def adapter_status() -> list[dict]:
    return [
        {
            "id": tool,
            "name": label,
            "input_format": format_,
            "candidate_found": _find_on_path(tool) is not None,
        }
        for tool, (label, format_) in TOOLS.items()
    ]


def _read_capture(path: Path) -> bytes:
    try:
        with require_local_file(path).open("rb") as stream:
            info = fstat(stream.fileno())
            if not S_ISREG(info.st_mode) or info.st_size > MAX_INPUT_BYTES:
                raise ConfigurationError("Choose a regular tool output file no larger than 1 MiB.")
            raw = stream.read(MAX_INPUT_BYTES + 1)
    except OSError:
        raise ConfigurationError("The local tool output could not be read.") from None
    if not raw or len(raw) > MAX_INPUT_BYTES:
        raise ConfigurationError("Choose a nonempty tool output file no larger than 1 MiB.")
    return raw


def _scoped(policy: ScopePolicy, target: str) -> str:
    if not policy.target(target).allowed:
        raise ScopeViolationError("Tool evidence contains a target outside the pinned scope.")
    return target


def preflight_capture_targets(
    tool: Tool,
    store: ScopeReview,
    assessment: UUID,
    targets: Sequence[str],
    *,
    expected_revision: int | None = None,
) -> tuple[int, int]:
    """Validate explicit targets for offline evidence intake and return the revision and count."""
    if tool not in TOOLS:
        raise ConfigurationError("The requested tool evidence profile is unsupported.")
    if not 1 <= len(targets) <= MAX_PREFLIGHT_TARGETS:
        raise ConfigurationError(f"Supply 1 to {MAX_PREFLIGHT_TARGETS} explicit targets.")
    revision = store.active_evidence_scope(assessment, require_rollback_journal=True)
    if expected_revision is not None and revision.revision != expected_revision:
        raise ConfigurationError("The expected revision does not match the pinned assessment.")
    policy = ScopePolicy(revision.rules)
    validated = set()
    for target in targets:
        try:
            if not 1 <= len(target) <= 253:
                raise ValueError
            normalized = (
                canonical_host(str(ip_address(target)))
                if tool == "nmap"
                else canonical_domain(target)
            )
        except ValueError:
            raise ConfigurationError(
                "Supply individual literal IPs or DNS names for this evidence type."
            ) from None
        _scoped(policy, normalized)
        if tool == "httpx" and not any(
            policy.target(f"{scheme}://{normalized}").allowed for scheme in ("http", "https")
        ):
            raise ScopeViolationError("The hostname has no approved standard HTTP(S) origin.")
        validated.add(normalized)
    if tool == "httpx" and not store.has_accepted_hostnames(assessment, sorted(validated)):
        raise ScopeViolationError("HTTPX evidence requires previously accepted hostnames.")
    if store.active_evidence_scope(assessment, require_rollback_journal=True) != revision:
        raise ScopeViolationError("The pinned assessment scope changed during the preflight.")
    return revision.revision, len(validated)


def _nmap(
    text: str,
    assessment: UUID,
    revision: ScopeRevision,
    policy: ScopePolicy,
    stamp: datetime,
    source: str,
    digest: str,
) -> tuple[list[str], str | None]:
    # A plain Nmap declaration carries no external identifiers or entity definitions.
    text = text.replace("<!DOCTYPE nmaprun>", "", 1)
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        raise ConfigurationError("Extended XML document declarations are unsupported.")
    root = ElementTree.fromstring(text)
    if root.tag != "nmaprun" or root.get("scanner") != "nmap":
        raise ConfigurationError("Expected a structured Nmap XML document.")
    version = root.get("version")
    if version is not None and not _VERSION.fullmatch(version):
        raise ConfigurationError("The supplied Nmap version format is unsupported.")
    records = []
    for host in root.findall("host"):
        addresses = [
            entry.get("addr", "")
            for entry in host.findall("address")
            if entry.get("addrtype") in {"ipv4", "ipv6"}
        ]
        ports = host.findall("./ports/port")
        if not ports:
            continue
        if len(addresses) != 1:
            raise ConfigurationError("Each reported TCP host must carry exactly one IP address.")
        target = _scoped(policy, str(ip_address(addresses[0])))
        for item in ports:
            state = item.find("state")
            if (
                item.get("protocol") != "tcp"
                or state is None
                or state.get("state") not in PORT_STATES
            ):
                raise ConfigurationError(
                    "Only explicit, supported TCP port states can be normalized."
                )
            observed = PortObservation.model_validate(
                {
                    "schema_version": 1,
                    "assessment_id": assessment,
                    "scope_revision": revision.revision,
                    "target": target,
                    "port": int(item.get("portid", "")),
                    "protocol": "tcp",
                    "state": state.get("state"),
                    "observed_at": stamp,
                    "source": source,
                    "evidence_ref": f"sha256-{digest[:56]}",
                }
            )
            records.append(observed.model_dump_json(exclude_none=True))
            if len(records) > MAX_RECORDS:
                raise ConfigurationError("Tool evidence exceeds 1,000 records.")
    return records, version


def _lines(text: str):
    lines = text.splitlines()
    if len(lines) > MAX_RECORDS or any(len(line) > 16_384 for line in lines):
        raise ConfigurationError("Tool evidence exceeds the supported line or record limit.")
    return (line.strip() for line in lines if line.strip())


def _under_parent(host: str, parent: str) -> bool:
    return host == parent or host.endswith("." + parent)


def _subfinder(text: str, policy: ScopePolicy, parent: str) -> list[str]:
    result = []
    for line in _lines(text):
        value = json.loads(line)["host"] if line.startswith("{") else line
        host = canonical_domain(value)
        if not _under_parent(host, parent):
            raise ScopeViolationError("A reported hostname is outside the supplied root domain.")
        result.append(_scoped(policy, host))
    return result


def _httpx(
    text: str,
    policy: ScopePolicy,
    parent: str,
    stamp: datetime,
    revision: ScopeRevision,
    known_hosts: set[str],
    checked_at: datetime,
) -> list[str]:
    result = []
    for line in _lines(text):
        raw = json.loads(line)
        url = urlsplit(raw["url"])
        if (
            url.scheme not in {"http", "https"}
            or url.username is not None
            or url.password is not None
            or url.path not in ("", "/")
            or url.query
            or url.fragment
            or url.port not in (None, 80 if url.scheme == "http" else 443)
        ):
            raise ConfigurationError("HTTPX evidence must identify a standard HTTP(S) origin.")
        host = canonical_domain(url.hostname or "")
        if not _under_parent(host, parent) or host not in known_hosts:
            raise ScopeViolationError(
                "HTTPX evidence must name a previously accepted scoped hostname."
            )
        _scoped(policy, f"{url.scheme}://{host}")
        if raw.get("location") or raw.get("final_url"):
            raise ConfigurationError("Redirects are outside this offline HTTPX evidence profile.")
        observation = HTTPObservation.model_validate_json(
            json.dumps(
                {
                    "hostname": host,
                    "scheme": url.scheme,
                    "outcome": "reachable",
                    "observed_at": stamp.isoformat(),
                    "http_status": raw["status_code"],
                    "dns_answers": raw["dns_answers"],
                    "expected_ip": raw["expected_ip"],
                    "observed_peer": raw["observed_peer"],
                }
            )
        )
        if (
            review_http_observation(host, observation, policy, revision.approved_at, checked_at)
            != "allowed"
        ):
            raise ScopeViolationError(
                "HTTPX address evidence did not pass pinned scope validation."
            )
        result.append(observation.model_dump_json(exclude_none=True))
    return result


def normalize_capture(
    tool: Tool,
    path: Path,
    store: ScopeReview,
    assessment: UUID,
    observed_at: datetime,
    *,
    parent: str | None = None,
) -> CapturedEvidence:
    revision = store.active_evidence_scope(assessment)
    now = datetime.now(UTC)
    if observed_at.tzinfo is None or not revision.approved_at <= observed_at <= now:
        raise ConfigurationError("Supply an observed UTC date and time inside the approval window.")
    policy = ScopePolicy(revision.rules)
    if tool != "nmap":
        if parent is None:
            raise ConfigurationError("Supply the approved root with --parent.")
        try:
            parent = canonical_domain(parent)
        except ValueError:
            raise ConfigurationError("Supply a valid root domain.") from None
        _scoped(policy, parent)
    raw = _read_capture(path)
    digest = sha256(raw).hexdigest()
    source = f"{tool}-{digest[:24]}"
    version = None
    try:
        text = raw.decode("utf-8-sig")
        if tool == "nmap":
            records, version = _nmap(
                text, assessment, revision, policy, observed_at, source, digest
            )
        elif tool == "subfinder" and parent is not None:
            records = _subfinder(text, policy, parent)
        elif tool == "httpx" and parent is not None:
            known_hosts = {item.hostname for item in store.hostname_observations(assessment)}
            records = _httpx(text, policy, parent, observed_at, revision, known_hosts, now)
        else:
            raise ConfigurationError("The requested tool evidence profile is unavailable.")
    except (
        ValueError,
        AttributeError,
        TypeError,
        KeyError,
        RecursionError,
        ElementTree.ParseError,
    ):
        raise ConfigurationError(
            "The tool output does not match the supported evidence format."
        ) from None
    if not records:
        raise ConfigurationError("The file contains no supported tool observations.")
    if store.active_evidence_scope(assessment) != revision:
        raise ScopeViolationError("The pinned assessment scope changed while reading evidence.")
    return CapturedEvidence(
        tool, assessment, revision.revision, digest, version, tuple(dict.fromkeys(records))
    )
