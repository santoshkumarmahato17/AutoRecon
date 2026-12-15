"""Persist scope approvals and audit decisions on supplied evidence."""

import sqlite3
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from uuid import UUID, uuid4

from autorecon.core.exceptions import (
    AuthorizationError,
    ConfigurationError,
    ScopeViolationError,
    StorageError,
    TargetValidationError,
)
from autorecon.core.scope import (
    Decision,
    DNSFailure,
    ScopePolicy,
    ScopeRules,
    canonical_domain,
    canonical_host,
)
from autorecon.models.directory_observations import (
    MAX_DIRECTORY_RECORDS,
    DirectoryImportSummary,
    DirectoryObservation,
    parse_directory_observation,
)
from autorecon.models.hostnames import (
    DEFAULT_MAX_ACCEPTED,
    MAX_HOSTNAME_ROWS,
    HostnameImportSummary,
    HostnameObservation,
    validate_source_label,
)
from autorecon.models.http_observations import (
    MAX_HTTP_RECORDS,
    HTTPImportSummary,
    HTTPMetadata,
    HTTPObservation,
    StoredHTTPObservation,
)
from autorecon.models.port_observations import (
    MAX_PORT_RECORDS,
    PortImportSummary,
    PortObservation,
    parse_port_observation,
)
from autorecon.modules.hosts.service import parse_http_observation, review_http_observation
from autorecon.storage.assessment_history import require_active_assessment
from autorecon.storage.database import read_schema_version
from autorecon.storage.directory_observations import (
    create_directory_table,
    directory_location,
    directory_observation_exists,
    directory_target,
    save_directory_observation,
)
from autorecon.storage.import_history import ImportBatch, ImportTrace, start_import_batch
from autorecon.utils.evidence_concurrency import (
    DEFAULT_EVIDENCE_QUEUE,
    DEFAULT_EVIDENCE_WORKERS,
    ordered_evidence_map,
)
from autorecon.utils.file_manager import resolve_local_path

DEFAULT_RETENTION_DAYS = 90

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scope_revisions (
    scope_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    previous_revision INTEGER,
    operator_id TEXT NOT NULL,
    approved_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    acknowledged INTEGER NOT NULL CHECK (acknowledged = 1),
    reason TEXT NOT NULL,
    rules TEXT NOT NULL,
    PRIMARY KEY (scope_id, revision),
    FOREIGN KEY (scope_id, previous_revision) REFERENCES scope_revisions (scope_id, revision)
);
CREATE TABLE IF NOT EXISTS scope_assessments (
    assessment_id TEXT PRIMARY KEY,
    scope_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    FOREIGN KEY (scope_id, revision) REFERENCES scope_revisions (scope_id, revision)
);
CREATE TABLE IF NOT EXISTS audit_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at TEXT NOT NULL,
    kind TEXT NOT NULL,
    scope_id TEXT,
    revision INTEGER,
    assessment_id TEXT,
    allowed INTEGER CHECK (allowed IN (0, 1)),
    reason TEXT NOT NULL,
    removed_count INTEGER,
    FOREIGN KEY (scope_id, revision) REFERENCES scope_revisions (scope_id, revision),
    FOREIGN KEY (assessment_id) REFERENCES scope_assessments (assessment_id)
);
CREATE INDEX IF NOT EXISTS audit_events_occurred_at ON audit_events (occurred_at);
CREATE TABLE IF NOT EXISTS hostname_findings (
    assessment_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    PRIMARY KEY (assessment_id, hostname),
    FOREIGN KEY (assessment_id) REFERENCES scope_assessments (assessment_id)
);
CREATE TABLE IF NOT EXISTS hostname_observations (
    assessment_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    source TEXT NOT NULL,
    original_hostname TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    PRIMARY KEY (assessment_id, hostname, source, original_hostname),
    FOREIGN KEY (assessment_id, hostname) REFERENCES hostname_findings (assessment_id, hostname)
);
CREATE TABLE IF NOT EXISTS http_observations (
    observation_id INTEGER PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    scheme TEXT NOT NULL CHECK (scheme IN ('http', 'https')),
    port INTEGER NOT NULL CHECK (
        (scheme = 'http' AND port = 80) OR (scheme = 'https' AND port = 443)
    ),
    outcome TEXT NOT NULL CHECK (outcome IN ('reachable', 'unreachable', 'failed')),
    http_status INTEGER,
    error_category TEXT,
    final_origin TEXT,
    observed_at TEXT NOT NULL,
    imported_at TEXT NOT NULL,
    source TEXT NOT NULL,
    metadata TEXT NOT NULL,
    FOREIGN KEY (assessment_id, hostname) REFERENCES hostname_findings (assessment_id, hostname)
);
CREATE INDEX IF NOT EXISTS http_observations_assessment_time
ON http_observations (assessment_id, observed_at, observation_id);
"""

_PORT_OBSERVATIONS_SCHEMA = """
CREATE TABLE IF NOT EXISTS port_observations (
    observation_id INTEGER PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    scope_revision INTEGER NOT NULL,
    target TEXT NOT NULL,
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    protocol TEXT NOT NULL CHECK (protocol = 'tcp'),
    state TEXT NOT NULL CHECK (state IN ('open', 'closed', 'filtered', 'unknown')),
    observed_at TEXT NOT NULL,
    imported_at TEXT NOT NULL,
    source TEXT NOT NULL,
    evidence_ref TEXT,
    FOREIGN KEY (assessment_id, scope_revision)
        REFERENCES scope_assessments (assessment_id, revision)
)
"""


class RevisionReason(StrEnum):
    """Recorded reasons for an operator-approved revision."""

    SCOPE_CHANGED = "scope_changed"
    AUTHORIZATION_RENEWED = "authorization_renewed"
    CORRECTION = "correction"


@dataclass(frozen=True)
class ScopeRevision:
    scope_id: UUID
    revision: int
    previous_revision: int | None
    operator_id: UUID
    approved_at: datetime
    expires_at: datetime
    acknowledged: bool
    reason: str
    rules: ScopeRules


@dataclass(frozen=True)
class AuditEvent:
    event_id: int
    occurred_at: str
    kind: str
    scope_id: str | None
    revision: int | None
    assessment_id: str | None
    allowed: bool | None
    reason: str
    removed_count: int | None


def _utc(value: datetime) -> datetime:
    if value.utcoffset() is None:
        raise ValueError("Timestamps must include a timezone.")
    return value.astimezone(UTC)


def _timestamp(value: datetime) -> str:
    return value.isoformat(timespec="microseconds")


def _require_active_approval(revision: ScopeRevision, now: datetime) -> None:
    if not revision.acknowledged or not revision.approved_at <= now < revision.expires_at:
        raise AuthorizationError("An active, acknowledged scope revision is required.")


def _bounded_batch(records: Iterable[str], limit: int, message: str) -> Iterator[str]:
    if isinstance(records, (str, bytes)) or (
        isinstance(records, Sequence) and len(records) > limit
    ):
        raise ConfigurationError(message)
    for index, record in enumerate(records, start=1):
        if index > limit:
            raise ConfigurationError(message)
        yield record


def _port_target(target: str, policy: ScopePolicy) -> str:
    try:
        normalized = canonical_host(target)
    except ValueError:
        raise TargetValidationError("Supply a single hostname or IP address.") from None
    if not policy.target(normalized).allowed:
        raise ScopeViolationError("The target is outside approved scope.")
    return normalized


class ScopeReview:
    """Store versioned approval and review offline evidence for an assessment."""

    def __init__(
        self,
        path: Path,
        *,
        retention_days: int = DEFAULT_RETENTION_DAYS,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        read_only: bool = False,
        initialize: bool = True,
        import_trace: ImportTrace | None = None,
    ) -> None:
        if type(retention_days) is not int or retention_days <= 0:
            raise ValueError("Audit retention must be a positive integer number of days.")
        self._path = resolve_local_path(path)
        self._retention = timedelta(days=retention_days)
        self._clock = clock
        self._read_only = read_only
        self._import_trace = import_trace
        self._schema_initialized = initialize and not read_only
        if self._schema_initialized:
            with self._connection() as connection:
                connection.executescript(_SCHEMA)

    def approve(
        self, operator_id: UUID, rules: ScopeRules, *, acknowledged: bool, expires_at: datetime
    ) -> ScopeRevision:
        """Record an operator's initial scope approval."""
        if not isinstance(operator_id, UUID) or acknowledged is not True:
            raise AuthorizationError("Explicit authorization acknowledgement is required.")
        with self._connection(write=True) as connection:
            now = _utc(self._clock())
            expiry = _utc(expires_at)
            if expiry <= now:
                raise AuthorizationError("Scope approval must expire after it is approved.")
            revision = ScopeRevision(
                uuid4(), 1, None, operator_id, now, expiry, True, "initial_approval", rules
            )
            self._write_revision(connection, revision)
            self._event(connection, now, "authorization", revision.reason, revision, allowed=True)
        return revision

    def revise(
        self,
        scope_id: UUID,
        operator_id: UUID,
        rules: ScopeRules,
        *,
        previous_revision: int,
        acknowledged: bool,
        expires_at: datetime,
        reason: RevisionReason,
    ) -> ScopeRevision:
        """Create an approved revision without changing existing assessment bindings."""
        if not isinstance(reason, RevisionReason):
            raise AuthorizationError("A scope revision requires a recognized reason.")
        with self._connection(write=True) as connection:
            prior = self._latest(connection, scope_id)
            if prior.operator_id != operator_id or acknowledged is not True:
                raise AuthorizationError("The recorded operator must acknowledge the revision.")
            if prior.revision != previous_revision:
                raise AuthorizationError("Revalidate the latest scope revision before approving.")
            now = _utc(self._clock())
            expiry = _utc(expires_at)
            if now < prior.approved_at or expiry <= now:
                raise AuthorizationError("Scope revision timestamps are invalid.")
            revision = ScopeRevision(
                scope_id,
                prior.revision + 1,
                prior.revision,
                operator_id,
                now,
                expiry,
                True,
                reason.value,
                rules,
            )
            self._write_revision(connection, revision)
            self._event(connection, now, "scope_revision", revision.reason, revision, allowed=True)
        return revision

    def open_assessment(
        self, scope_id: UUID, operator_id: UUID, *, revision: int, acknowledged: bool
    ) -> UUID:
        """Pin a local evidence assessment to the currently approved revision."""
        with self._connection(write=True) as connection:
            current = self._latest(connection, scope_id)
            now = _utc(self._clock())
            if operator_id != current.operator_id or acknowledged is not True:
                reason = "operator_acknowledgement_required"
            elif current.revision != revision:
                reason = "scope_revision_changed"
            elif not current.approved_at <= now < current.expires_at:
                reason = "expired_approval"
            else:
                assessment_id = uuid4()
                connection.execute(
                    "INSERT INTO scope_assessments VALUES (?, ?, ?)",
                    (str(assessment_id), str(scope_id), current.revision),
                )
                self._event(
                    connection,
                    now,
                    "authorization",
                    "assessment_acknowledged",
                    current,
                    assessment_id=assessment_id,
                    allowed=True,
                )
                return assessment_id
            self._event(connection, now, "authorization", reason, current, allowed=False)
        raise AuthorizationError(
            "A current scope revision and operator acknowledgement are required."
        )

    def review_target(self, assessment_id: UUID, target: str) -> Decision:
        return self._review(assessment_id, "target", lambda policy: policy.target(target))

    def active_evidence_scope(
        self, assessment_id: UUID, *, require_rollback_journal: bool = False
    ) -> ScopeRevision:
        """Read the pinned scope after confirming that evidence intake is currently allowed."""
        if require_rollback_journal:
            self._require_rollback_journal()
        with self._connection(read_only=True) as connection:
            connection.execute("BEGIN")
            revision = self._assessment_revision(connection, assessment_id)
            require_active_assessment(connection, assessment_id)
            _require_active_approval(revision, _utc(self._clock()))
            return revision

    def validate_target(self, assessment_id: UUID, target: str) -> int:
        """Validate target scope offline and return the pinned revision number."""
        self._require_rollback_journal()
        with self._connection() as connection:
            revision = self._assessment_revision(connection, assessment_id)
            require_active_assessment(connection, assessment_id)
            _require_active_approval(revision, _utc(self._clock()))
            decision = ScopePolicy(revision.rules).target(target)
            if decision.reason == "invalid_target":
                raise TargetValidationError("Supply a valid target.")
            if not decision.allowed:
                raise ScopeViolationError("The target is outside approved scope.")
            return revision.revision

    def review_dns(
        self,
        assessment_id: UUID,
        host: str,
        answers: Sequence[str],
        *,
        failure: DNSFailure | None = None,
    ) -> Decision:
        """Review supplied address evidence or a redacted lookup failure category."""
        return self._review(
            assessment_id, "dns", lambda policy: policy.dns(host, answers, failure=failure)
        )

    def review_peer(
        self,
        assessment_id: UUID,
        host: str,
        answers: Sequence[str],
        observed_ip: str | None,
        *,
        expected_ip: str | None = None,
    ) -> Decision:
        """Review a peer observation and an optional selected address from the evidence."""
        return self._review(
            assessment_id,
            "peer",
            lambda policy: policy.peer(host, answers, observed_ip, expected_ip=expected_ip),
        )

    def review_redirect(
        self, assessment_id: UUID, source: str, location: str, answers: Sequence[str]
    ) -> Decision:
        return self._review(
            assessment_id, "redirect", lambda policy: policy.redirect(source, location, answers)
        )

    def validate_hostname_parent(
        self, assessment_id: UUID, parent: str, *, dry_run: bool = False
    ) -> None:
        """Check an import's base domain and assessment without writing an audit event."""
        if dry_run:
            self._require_rollback_journal()
        with self._connection() as connection:
            revision = self._assessment_revision(connection, assessment_id)
            require_active_assessment(connection, assessment_id)
            self._hostname_policy(revision, parent, _utc(self._clock()))

    def import_hostnames(
        self,
        assessment_id: UUID,
        parent: str,
        hostnames: Iterable[str],
        *,
        source: str,
        max_accepted: int = DEFAULT_MAX_ACCEPTED,
        workers: int = DEFAULT_EVIDENCE_WORKERS,
        queue_size: int = DEFAULT_EVIDENCE_QUEUE,
    ) -> HostnameImportSummary:
        """Persist scoped hostname evidence and its audit in a single transaction."""
        validate_source_label(source)
        if isinstance(hostnames, (str, bytes)):
            raise ConfigurationError("Supply a sequence of hostname records.")
        if type(max_accepted) is not int or not 1 <= max_accepted <= MAX_HOSTNAME_ROWS:
            raise ConfigurationError(f"Maximum accepted must be between 1 and {MAX_HOSTNAME_ROWS}.")
        accepted = rejected = duplicates = 0
        with self._connection(write=True) as connection, ExitStack() as tasks:
            revision = self._assessment_revision(connection, assessment_id)
            require_active_assessment(connection, assessment_id)
            now = _utc(self._clock())
            parent, policy = self._hostname_policy(revision, parent, now)
            self._initialize_import_schema(connection)
            batch = _bounded_batch(
                hostnames, MAX_HOSTNAME_ROWS, f"Hostname input exceeds {MAX_HOSTNAME_ROWS} records."
            )
            history = start_import_batch(
                connection,
                assessment_id,
                revision.revision,
                "hostname",
                _timestamp(now),
                {"source": source, "parent": parent, "max_accepted": max_accepted},
            )
            results = tasks.enter_context(
                ordered_evidence_map(
                    lambda item: (item, self._hostname_decision(parent, item, policy)),
                    history.records(batch) if history else batch,
                    workers=workers,
                    queue_size=queue_size,
                )
            )
            for original, (hostname, reason) in results:
                if hostname is not None:
                    reason = self._save_hostname(
                        connection,
                        assessment_id,
                        hostname,
                        original,
                        source,
                        now,
                        allow_new=accepted < max_accepted,
                        history=history,
                    )
                accepted += reason == "accepted"
                duplicates += reason == "duplicate"
                rejected += reason not in {"accepted", "duplicate"}
                allowed = reason in {"accepted", "duplicate"}
                event_id = self._event(
                    connection,
                    now,
                    "hostname_import",
                    reason,
                    revision,
                    assessment_id=assessment_id,
                    allowed=allowed,
                )
                if history:
                    history.audit(event_id, reason, allowed=allowed)
            if not revision.approved_at <= _utc(self._clock()) < revision.expires_at:
                raise AuthorizationError("The assessment approval expired during import.")
            summary = HostnameImportSummary(
                accepted + rejected + duplicates, accepted, rejected, duplicates
            )
            return history.finish(summary, self._import_trace) if history else summary

    def hostname_observations(self, assessment_id: UUID) -> tuple[HostnameObservation, ...]:
        """Read previously accepted evidence with its original scope revision."""
        with self._connection() as connection:
            revision = self._assessment_revision(connection, assessment_id)
            rows = connection.execute(
                """SELECT f.hostname, f.first_seen_at, o.original_hostname, o.source, o.observed_at
                FROM hostname_findings f JOIN hostname_observations o
                USING (assessment_id, hostname)
                WHERE f.assessment_id = ? ORDER BY f.hostname, o.source, o.original_hostname""",
                (str(assessment_id),),
            )
            return tuple(
                HostnameObservation(
                    assessment_id,
                    revision.scope_id,
                    revision.revision,
                    row["hostname"],
                    row["original_hostname"],
                    row["source"],
                    datetime.fromisoformat(row["first_seen_at"]),
                    datetime.fromisoformat(row["observed_at"]),
                )
                for row in rows
            )

    def has_accepted_hostnames(self, assessment_id: UUID, hostnames: Sequence[str]) -> bool:
        """Check specific hostname findings in a read-only assessment snapshot."""
        self._require_rollback_journal()
        with self._connection(read_only=True) as connection:
            connection.execute("BEGIN")
            return all(
                connection.execute(
                    "SELECT 1 FROM hostname_findings WHERE assessment_id = ? AND hostname = ?",
                    (str(assessment_id), hostname),
                ).fetchone()
                for hostname in hostnames
            )

    def import_http_observations(
        self,
        assessment_id: UUID,
        parent: str,
        records: Iterable[str],
        *,
        source: str,
        workers: int = DEFAULT_EVIDENCE_WORKERS,
        queue_size: int = DEFAULT_EVIDENCE_QUEUE,
    ) -> HTTPImportSummary:
        """Review supplied JSON records and append accepted evidence and audit atomically."""
        validate_source_label(source)
        batch = _bounded_batch(
            records,
            MAX_HTTP_RECORDS,
            f"Supply a sequence of at most {MAX_HTTP_RECORDS} HTTP records.",
        )
        counts = {"reachable": 0, "unreachable": 0, "rejected": 0, "failed": 0}
        with self._connection(write=True) as connection, ExitStack() as tasks:
            revision = self._assessment_revision(connection, assessment_id)
            require_active_assessment(connection, assessment_id)
            now = _utc(self._clock())
            parent, policy = self._hostname_policy(revision, parent, now)
            self._initialize_import_schema(connection)
            history = start_import_batch(
                connection,
                assessment_id,
                revision.revision,
                "http",
                _timestamp(now),
                {"source": source, "parent": parent},
            )
            results = tasks.enter_context(
                ordered_evidence_map(
                    parse_http_observation,
                    history.records(batch) if history else batch,
                    workers=workers,
                    queue_size=queue_size,
                )
            )
            for observation in results:
                hostname = None
                reason = "invalid_http_observation"
                if observation is not None:
                    hostname, reason = self._hostname_decision(parent, observation.hostname, policy)
                    if hostname is not None:
                        prior = connection.execute(
                            "SELECT 1 FROM hostname_findings "
                            "WHERE assessment_id = ? AND hostname = ?",
                            (str(assessment_id), hostname),
                        ).fetchone()
                        reason = (
                            review_http_observation(
                                hostname, observation, policy, revision.approved_at, now
                            )
                            if prior is not None
                            else "hostname_not_in_assessment"
                        )
                allowed = False
                if hostname is not None and observation is not None and reason == "allowed":
                    rowid = self._save_http_observation(
                        connection, assessment_id, hostname, observation, source, now
                    )
                    if history:
                        history.link("http_observations", rowid)
                    counts[observation.outcome] += 1
                    reason = observation.error_category or observation.outcome
                    allowed = True
                else:
                    counts["rejected"] += 1
                event_id = self._event(
                    connection,
                    now,
                    "http_import",
                    reason,
                    revision,
                    assessment_id=assessment_id,
                    allowed=allowed,
                )
                if history:
                    history.audit(event_id, reason, allowed=allowed)
            if not revision.approved_at <= _utc(self._clock()) < revision.expires_at:
                raise AuthorizationError("The assessment approval expired during import.")
            summary = HTTPImportSummary(
                sum(counts.values()),
                counts["reachable"],
                counts["unreachable"],
                counts["rejected"],
                counts["failed"],
            )
            return history.finish(summary, self._import_trace) if history else summary

    def import_port_observations(
        self,
        assessment_id: UUID,
        records: Iterable[str],
        *,
        target: str | None = None,
        dry_run: bool = False,
        workers: int = DEFAULT_EVIDENCE_WORKERS,
        queue_size: int = DEFAULT_EVIDENCE_QUEUE,
    ) -> PortImportSummary:
        """Review supplied port evidence and atomically save unique records and decisions."""
        batch = _bounded_batch(
            records, MAX_PORT_RECORDS, f"Supply a sequence of at most {MAX_PORT_RECORDS} records."
        )
        accepted = 0
        duplicates = 0
        state_counts: Counter[str] = Counter()
        rejection_reasons: Counter[str] = Counter()
        sources: set[str] = set()
        seen: set[PortObservation] = set()
        with (
            self._observation_import(assessment_id, dry_run) as (connection, revision, now),
            ExitStack() as tasks,
        ):
            policy = ScopePolicy(revision.rules)
            expected_target = _port_target(target, policy) if target is not None else None
            has_table = self._has_table(connection, "port_observations")
            history = start_import_batch(
                connection,
                assessment_id,
                revision.revision,
                "port",
                _timestamp(now),
                {"target": expected_target},
                dry_run=dry_run,
            )
            results = tasks.enter_context(
                ordered_evidence_map(
                    parse_port_observation,
                    history.records(batch) if history else batch,
                    workers=workers,
                    queue_size=queue_size,
                )
            )

            for index, (item, reason) in enumerate(results):
                if index == 0 and not dry_run:
                    self._create_port_observations_table(connection)
                    has_table = True
                if item is not None:
                    item, reason = self._validate_port_record(
                        item, assessment_id, revision, policy, now, expected_target
                    )
                if item is None:
                    assert reason is not None
                    rejection_reasons[reason] += 1
                else:
                    sources.add(item.source)
                    if item in seen or (has_table and self._has_port_observation(connection, item)):
                        reason = "duplicate_port_observation"
                        duplicates += 1
                    else:
                        reason = "port_observation_accepted"
                        if dry_run:
                            seen.add(item)
                        else:
                            rowid = self._save_port_observation(connection, item, now)
                            if history:
                                history.link("port_observations", rowid)
                        accepted += 1
                        state_counts[item.state] += 1
                if not dry_run:
                    event_id = self._event(
                        connection,
                        now,
                        "port_import",
                        reason,
                        revision,
                        assessment_id=assessment_id,
                        allowed=item is not None,
                    )
                    if history:
                        history.audit(event_id, reason, allowed=item is not None)
            summary = PortImportSummary(
                assessment_id=assessment_id,
                scope_revision=revision.revision,
                received=accepted + duplicates + rejection_reasons.total(),
                accepted=accepted,
                rejected=rejection_reasons.total(),
                duplicates=duplicates,
                state_counts=dict(state_counts),
                rejection_reasons=dict(rejection_reasons),
                sources=tuple(sorted(sources)),
            )
            return history.finish(summary, self._import_trace) if history else summary

    def import_directory_observations(
        self,
        assessment_id: UUID,
        records: Iterable[str],
        *,
        target: str | None = None,
        dry_run: bool = False,
        workers: int = DEFAULT_EVIDENCE_WORKERS,
        queue_size: int = DEFAULT_EVIDENCE_QUEUE,
    ) -> DirectoryImportSummary:
        """Review and optionally store supplied directory observations and scoped audit."""
        batch = _bounded_batch(
            records,
            MAX_DIRECTORY_RECORDS,
            f"Supply a sequence of at most {MAX_DIRECTORY_RECORDS} records.",
        )
        classifications: Counter[str] = Counter()
        rejections: Counter[str] = Counter()
        sources: set[str] = set()
        seen: set[DirectoryObservation] = set()
        duplicates = 0
        with (
            self._observation_import(assessment_id, dry_run) as (connection, revision, now),
            ExitStack() as tasks,
        ):
            policy = ScopePolicy(revision.rules)
            restriction = directory_target(target, policy) if target is not None else None
            has_table = self._has_table(connection, "directory_observations")
            restricted_host, restricted_origin = restriction or (None, None)
            history = start_import_batch(
                connection,
                assessment_id,
                revision.revision,
                "directory",
                _timestamp(now),
                {"host": restricted_host, "origin": restricted_origin},
                dry_run=dry_run,
            )
            results = tasks.enter_context(
                ordered_evidence_map(
                    parse_directory_observation,
                    history.records(batch) if history else batch,
                    workers=workers,
                    queue_size=queue_size,
                )
            )

            for index, (item, reason) in enumerate(results):
                if index == 0 and not dry_run:
                    self._create_assessment_binding_index(connection)
                    create_directory_table(connection)
                    has_table = True
                location = None
                if item is not None:
                    if item.assessment_id != assessment_id:
                        reason = "assessment_mismatch"
                    elif item.scope_revision != revision.revision:
                        reason = "scope_revision_mismatch"
                    elif not revision.approved_at <= item.observed_at <= now:
                        reason = "observation_outside_approval"
                    else:
                        location, reason = directory_location(item, policy, restriction)

                allowed = item is not None and location is not None
                assert reason is not None
                if item is None or location is None:
                    rejections[reason] += 1
                else:
                    sources.add(item.source)
                    if item in seen or (
                        has_table and directory_observation_exists(connection, item)
                    ):
                        reason = "duplicate_directory_observation"
                        duplicates += 1
                    else:
                        classifications[item.reported_classification] += 1
                        if dry_run:
                            seen.add(item)
                        else:
                            rowid = save_directory_observation(
                                connection, item, location, _timestamp(now)
                            )
                            if history:
                                history.link("directory_observations", rowid)
                if not dry_run:
                    event_id = self._event(
                        connection,
                        now,
                        "directory_import",
                        reason,
                        revision,
                        assessment_id=assessment_id,
                        allowed=allowed,
                    )
                    if history:
                        history.audit(event_id, reason, allowed=allowed)

            summary = DirectoryImportSummary(
                assessment_id=assessment_id,
                scope_revision=revision.revision,
                received=classifications.total() + duplicates + rejections.total(),
                accepted=classifications.total(),
                rejected=rejections.total(),
                duplicates=duplicates,
                classification_counts=dict(classifications),
                rejection_reasons=dict(rejections),
                sources=tuple(sorted(sources)),
            )
            return history.finish(summary, self._import_trace) if history else summary

    @contextmanager
    def _observation_import(
        self, assessment_id: UUID, dry_run: bool
    ) -> Iterator[tuple[sqlite3.Connection, ScopeRevision, datetime]]:
        if dry_run:
            self._require_rollback_journal()
        with self._connection(write=not dry_run, read_only=dry_run) as connection:
            if dry_run:
                connection.execute("BEGIN")
            revision = self._assessment_revision(connection, assessment_id)
            require_active_assessment(connection, assessment_id)
            now = _utc(self._clock())
            _require_active_approval(revision, now)
            yield connection, revision, now
            if not dry_run and _utc(self._clock()) >= revision.expires_at:
                raise AuthorizationError("The assessment approval expired during import.")

    @staticmethod
    def _has_table(connection: sqlite3.Connection, name: str) -> bool:
        return (
            connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)
            ).fetchone()
            is not None
        )

    def _initialize_import_schema(self, connection: sqlite3.Connection) -> None:
        if not self._schema_initialized:
            # executescript would commit the active import transaction.
            for statement in _SCHEMA.strip().removesuffix(";").split(";"):
                connection.execute(statement)

    @staticmethod
    def _validate_port_record(
        item: PortObservation,
        assessment_id: UUID,
        revision: ScopeRevision,
        policy: ScopePolicy,
        now: datetime,
        expected_target: str | None,
    ) -> tuple[PortObservation | None, str | None]:
        if item.assessment_id != assessment_id:
            return None, "assessment_mismatch"
        if item.scope_revision != revision.revision:
            return None, "scope_revision_mismatch"
        try:
            target = _port_target(item.target, policy)
        except TargetValidationError:
            return None, "invalid_target"
        except ScopeViolationError:
            return None, "outside_scope"
        if expected_target is not None and target != expected_target:
            return None, "target_mismatch"
        if not revision.approved_at <= item.observed_at <= now:
            return None, "observation_outside_approval"
        return item.model_copy(update={"target": target}), None

    @staticmethod
    def _create_assessment_binding_index(connection: sqlite3.Connection) -> None:
        connection.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS scope_assessments_port_binding "
            "ON scope_assessments (assessment_id, revision)"
        )

    @classmethod
    def _create_port_observations_table(cls, connection: sqlite3.Connection) -> None:
        cls._create_assessment_binding_index(connection)
        connection.execute(_PORT_OBSERVATIONS_SCHEMA)
        connection.execute(
            """CREATE UNIQUE INDEX IF NOT EXISTS port_observations_identity ON port_observations
            (assessment_id, scope_revision, target, port, protocol, state, observed_at, source,
             COALESCE(evidence_ref, ''))"""
        )

    @staticmethod
    def _port_record_values(item: PortObservation) -> tuple[str, int, str, int, str, str, str, str]:
        return (
            str(item.assessment_id),
            item.scope_revision,
            item.target,
            item.port,
            item.protocol,
            item.state,
            _timestamp(item.observed_at),
            item.source,
        )

    @classmethod
    def _has_port_observation(cls, connection: sqlite3.Connection, item: PortObservation) -> bool:
        return (
            connection.execute(
                """SELECT 1 FROM port_observations
            WHERE assessment_id = ? AND scope_revision = ? AND target = ? AND port = ?
                AND protocol = ? AND state = ? AND observed_at = ? AND source = ?
                AND COALESCE(evidence_ref, '') = ?""",
                (*cls._port_record_values(item), item.evidence_ref or ""),
            ).fetchone()
            is not None
        )

    @classmethod
    def _save_port_observation(
        cls, connection: sqlite3.Connection, item: PortObservation, now: datetime
    ) -> int | None:
        return connection.execute(
            """INSERT INTO port_observations
            (assessment_id, scope_revision, target, port, protocol, state, observed_at, source,
             evidence_ref, imported_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (*cls._port_record_values(item), item.evidence_ref, _timestamp(now)),
        ).lastrowid

    def _require_rollback_journal(self) -> None:
        try:
            with self._path.open("rb") as stream:
                header = stream.read(20)
        except OSError:
            raise StorageError("The scope review database could not be read.") from None
        if not header.startswith(b"SQLite format 3\x00") or header[18:20] != b"\x01\x01":
            raise StorageError("Offline dry run requires a rollback-journal SQLite database.")

    @staticmethod
    def _save_http_observation(
        connection: sqlite3.Connection,
        assessment_id: UUID,
        hostname: str,
        item: HTTPObservation,
        source: str,
        now: datetime,
    ) -> int | None:
        final_origin = (
            f"{item.scheme}://{hostname}:{item.port}" if item.final_url is not None else None
        )
        return connection.execute(
            """INSERT INTO http_observations
            (assessment_id, hostname, scheme, port, outcome, http_status, error_category,
             final_origin, observed_at, imported_at, source, metadata)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                str(assessment_id),
                hostname,
                item.scheme,
                item.port,
                item.outcome,
                item.http_status,
                item.error_category,
                final_origin,
                _timestamp(_utc(item.observed_at)),
                _timestamp(now),
                source,
                item.metadata.model_dump_json(),
            ),
        ).lastrowid

    def http_observations(self, assessment_id: UUID) -> tuple[StoredHTTPObservation, ...]:
        """Read the assessment's accepted historical HTTP evidence."""
        with self._connection() as connection:
            revision = self._assessment_revision(connection, assessment_id)
            rows = connection.execute(
                """SELECT * FROM http_observations WHERE assessment_id = ?
                ORDER BY observed_at, observation_id""",
                (str(assessment_id),),
            )
            return tuple(
                StoredHTTPObservation(
                    row["observation_id"],
                    assessment_id,
                    revision.scope_id,
                    revision.revision,
                    row["hostname"],
                    row["scheme"],
                    row["port"],
                    row["outcome"],
                    row["http_status"],
                    row["error_category"],
                    row["final_origin"],
                    datetime.fromisoformat(row["observed_at"]),
                    datetime.fromisoformat(row["imported_at"]),
                    row["source"],
                    HTTPMetadata.model_validate_json(row["metadata"]),
                )
                for row in rows
            )

    @staticmethod
    def _hostname_policy(
        revision: ScopeRevision, parent: str, now: datetime
    ) -> tuple[str, ScopePolicy]:
        _require_active_approval(revision, now)
        try:
            normalized = canonical_domain(parent)
        except ValueError:
            raise TargetValidationError("Supply a valid base domain.") from None
        policy = ScopePolicy(revision.rules)
        if not policy.target(normalized).allowed:
            raise ScopeViolationError("The base domain is outside approved scope.")
        return normalized, policy

    @staticmethod
    def _hostname_decision(
        parent: str, original: str, policy: ScopePolicy
    ) -> tuple[str | None, str]:
        if (
            not isinstance(original, str)
            or len(original.removesuffix(".")) > 253
            or any(char.isspace() or not char.isprintable() for char in original)
        ):
            return None, "invalid_hostname"
        try:
            hostname = canonical_domain(original)
        except ValueError:
            return None, "invalid_hostname"
        decision = policy.target(hostname)
        if not decision.allowed:
            return None, decision.reason
        if not hostname.endswith(f".{parent}"):
            return None, "outside_parent_domain"
        return hostname, "allowed"

    @staticmethod
    def _save_hostname(
        connection: sqlite3.Connection,
        assessment_id: UUID,
        hostname: str,
        original: str,
        source: str,
        now: datetime,
        *,
        allow_new: bool,
        history: ImportBatch | None = None,
    ) -> str:
        key = (str(assessment_id), hostname)
        seen = connection.execute(
            "SELECT 1 FROM hostname_findings WHERE assessment_id = ? AND hostname = ?", key
        ).fetchone()
        if seen is None:
            if not allow_new:
                return "limit_reached"
            connection.execute(
                "INSERT INTO hostname_findings VALUES (?, ?, ?)", (*key, _timestamp(now))
            )
        cursor = connection.execute(
            """INSERT INTO hostname_observations
            (assessment_id, hostname, source, original_hostname, observed_at) VALUES (?, ?, ?, ?, ?)
            ON CONFLICT (assessment_id, hostname, source, original_hostname) DO NOTHING""",
            (*key, source, original, _timestamp(now)),
        )
        if history and cursor.rowcount:
            history.link("hostname_observations", cursor.lastrowid)
        return "accepted" if seen is None else "duplicate"

    def audit_events(self) -> tuple[AuditEvent, ...]:
        """Return metadata-only events in append order."""
        with self._connection() as connection:
            rows = connection.execute("SELECT * FROM audit_events ORDER BY event_id")
            return tuple(
                AuditEvent(
                    row["event_id"],
                    row["occurred_at"],
                    row["kind"],
                    row["scope_id"],
                    row["revision"],
                    row["assessment_id"],
                    None if row["allowed"] is None else bool(row["allowed"]),
                    row["reason"],
                    row["removed_count"],
                )
                for row in rows
            )

    def cleanup_audit(self) -> int:
        """Explicitly remove expired events and record the count atomically."""
        with self._connection(write=True) as connection:
            if connection.execute("PRAGMA user_version").fetchone()[0] != 0:
                raise ConfigurationError("Use db cleanup for versioned database audit retention.")
            now = _utc(self._clock())
            removed = connection.execute(
                "DELETE FROM audit_events WHERE occurred_at < ?",
                (_timestamp(now - self._retention),),
            ).rowcount
            self._event(connection, now, "cleanup", "retention_cleanup", removed_count=removed)
            return removed

    @contextmanager
    def _connection(
        self, *, write: bool = False, read_only: bool = False
    ) -> Iterator[sqlite3.Connection]:
        read_only = self._read_only or read_only
        if write and read_only:
            raise StorageError("The scope review database is open for read-only use.")
        database = f"{self._path.as_uri()}?mode=ro" if read_only else str(self._path)
        try:
            with closing(sqlite3.connect(database, uri=read_only)) as connection, connection:
                connection.row_factory = sqlite3.Row
                connection.execute("PRAGMA foreign_keys = ON")
                connection.execute("PRAGMA trusted_schema = OFF")
                if write:
                    connection.execute("BEGIN IMMEDIATE")
                read_schema_version(connection)
                if not write or self._import_trace is None:
                    yield connection
                    return
                try:
                    yield connection
                    connection.commit()
                except BaseException:
                    if connection.in_transaction:
                        try:
                            connection.rollback()
                        except sqlite3.Error:
                            pass
                        else:
                            self._import_trace.rolled_back = True
                    raise
        except sqlite3.Error as exc:
            raise StorageError("The scope review database could not be updated or read.") from exc

    def _review(
        self, assessment_id: UUID, kind: str, evaluate: Callable[[ScopePolicy], Decision]
    ) -> Decision:
        with self._connection(write=True) as connection:
            revision = self._assessment_revision(connection, assessment_id)
            require_active_assessment(connection, assessment_id)
            now = _utc(self._clock())
            decision = (
                evaluate(ScopePolicy(revision.rules))
                if revision.approved_at <= now < revision.expires_at
                else Decision("expired_approval")
            )
            self._event(
                connection,
                now,
                kind,
                decision.reason,
                revision,
                assessment_id=assessment_id,
                allowed=decision.allowed,
            )
            return decision

    @staticmethod
    def _assessment_revision(connection: sqlite3.Connection, assessment_id: UUID) -> ScopeRevision:
        row = connection.execute(
            """SELECT r.* FROM scope_revisions r JOIN scope_assessments a
            ON a.scope_id = r.scope_id AND a.revision = r.revision
            WHERE a.assessment_id = ?""",
            (str(assessment_id),),
        ).fetchone()
        if row is None:
            raise AuthorizationError("Unknown scope assessment.")
        return ScopeReview._revision(row)

    @staticmethod
    def _latest(connection: sqlite3.Connection, scope_id: UUID) -> ScopeRevision:
        row = connection.execute(
            "SELECT * FROM scope_revisions WHERE scope_id = ? ORDER BY revision DESC LIMIT 1",
            (str(scope_id),),
        ).fetchone()
        if row is None:
            raise AuthorizationError("Unknown approved scope.")
        return ScopeReview._revision(row)

    @staticmethod
    def _revision(row: sqlite3.Row) -> ScopeRevision:
        return ScopeRevision(
            UUID(row["scope_id"]),
            row["revision"],
            row["previous_revision"],
            UUID(row["operator_id"]),
            datetime.fromisoformat(row["approved_at"]),
            datetime.fromisoformat(row["expires_at"]),
            bool(row["acknowledged"]),
            row["reason"],
            ScopeRules.model_validate_json(row["rules"]),
        )

    @staticmethod
    def _write_revision(connection: sqlite3.Connection, revision: ScopeRevision) -> None:
        connection.execute(
            "INSERT INTO scope_revisions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                str(revision.scope_id),
                revision.revision,
                revision.previous_revision,
                str(revision.operator_id),
                _timestamp(revision.approved_at),
                _timestamp(revision.expires_at),
                int(revision.acknowledged),
                revision.reason,
                revision.rules.model_dump_json(),
            ),
        )

    @staticmethod
    def _event(
        connection: sqlite3.Connection,
        now: datetime,
        kind: str,
        reason: str,
        scope: ScopeRevision | None = None,
        *,
        assessment_id: UUID | None = None,
        allowed: bool | None = None,
        removed_count: int | None = None,
    ) -> int | None:
        cursor = connection.execute(
            """INSERT INTO audit_events
            (occurred_at, kind, scope_id, revision, assessment_id, allowed, reason, removed_count)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                _timestamp(now),
                kind,
                str(scope.scope_id) if scope else None,
                scope.revision if scope else None,
                str(assessment_id) if assessment_id else None,
                allowed,
                reason,
                removed_count,
            ),
        )
        if cursor.rowcount != 1:
            raise StorageError("The audit decision could not be recorded.")
        return cursor.lastrowid
