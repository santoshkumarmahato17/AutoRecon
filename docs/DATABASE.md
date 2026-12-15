# SQLite data model

Phase 10 report collection uses a read transaction. Report bundles and digests are local files,
and generating a report requires no schema changes. See the [reporting audit](PHASE_10_AUDIT.md).

The Phase 13 dashboard derives asset identities, relationships, insights, and history from existing pinned evidence and import batches. SQLite stores no new asset or relationship tables. The HTTP importer’s supplied DNS answers and peer addresses are used during validation and are absent from persisted observations. [Relationship engine](RELATIONSHIP_ENGINE.md)

AutoRecon stores approvals, assessment bindings, locally supplied evidence, history, and audit decisions in SQLite. The wider scan and reporting schema remains proposed.

## Phase 3 scope review storage

| Table | Stored data |
|---|---|
| `scope_revisions` | Scope UUID and revision number form the primary key. Each revision points to its predecessor and records the operator UUID, approval and expiry times, acknowledgement, reason code, and normalized boundaries. |
| `scope_assessments` | Assessment UUID and a required reference to the approved scope revision. Existing bindings stay fixed when a new revision is approved. |
| `audit_events` | Event ID, UTC timestamp, kind, optional scope and assessment references, decision, reason code, and optional cleanup count. Index timestamps for retention. Raw evidence is excluded. |

Approval and revision writes are transactional with their audit events. Retention defaults to 90 days. Legacy databases use the existing audit cleanup behavior. Version 1 adds owner-scoped cleanup with a read-only preview and protects records linked to the assessment history.

DNS failure, timeout, missing answers, invalid evidence, and an address outside scope have distinct audit reason codes. Peer events distinguish invalid or unapproved destination evidence, a mismatch, and an unverifiable peer. Raw A/AAAA values, selected addresses, observed peer addresses, URLs, and resolver diagnostics are excluded from these events. The event schema is unchanged. If the write fails, the review reports a storage error instead of returning a decision.

## Imported hostname evidence

| Table | Stored data |
|---|---|
| `hostname_findings` | Assessment UUID and normalized hostname form the key. First-seen time is preserved. The assessment provides the pinned scope ID and revision. |
| `hostname_observations` | Assessment, normalized hostname, source label, and original valid hostname form the key. The observation records UTC time and references a finding. |

The two tables are added to existing databases when opened for writes. Repeated observations from the same source with the same original spelling leave the existing row intact. Distinct source labels or valid variants preserve provenance. Each processed record has an audit event. Rejected values have reason codes only. Findings, observations, and row decisions commit together, or roll back together.

## Imported HTTP evidence

`http_observations` appends an observation ID, assessment UUID, hostname, scheme, standard port, reported outcome, optional status and error category, optional final origin, observed and imported times, source label, and bounded metadata. A foreign key requires a previously accepted hostname in the same assessment. The assessment provides the immutable scope revision. The assessment and observation times form the retrieval index. The table is added when a scope database opens for writes.

Distinct import batches may append another historical observation for the same reported HTTP record. Version 1 suppresses exact batch retries. Existing records are preserved. Import and audit writes share one transaction. Rejected records leave audit reasons only. Full URLs and raw DNS and peer evidence are excluded from both the table and the audit log.

## Imported port evidence

`port_observations` stores the assessment UUID, pinned scope revision, canonical hostname or IP, port, protocol, reported state, UTC observation and import times, source label, and optional evidence reference. A foreign key ties each row to the selected assessment and its pinned revision. The table is added to an existing scope database within the first nonempty real port import transaction.

The observation identity includes the assessment and revision, canonical target, port, protocol, state, observation time, source, and evidence reference. Repeated evidence leaves the previous row and its import timestamp intact. Distinct observations append to the history. Accepted rows and redacted audit decisions commit or roll back together. Dry runs use rollback-journal databases and create neither the table nor any records. See the [Phase 6B format](PHASE_6B_AUDIT.md).

## Imported directory evidence

`directory_observations` stores the assessment UUID, pinned scope revision, canonical hostname or IP address, original and normalized URL and path, optional reported status code, optional reported content length, optional media type, reported classification, UTC observation and import times, source label, and optional evidence reference. A foreign key ties the row to the selected assessment and its pinned revision.

The first nonempty real import adds the table to an existing scope database inside the import transaction. An exact repeat for the same assessment and revision, with the same observation time in UTC, leaves the existing row and import timestamp intact. Distinct evidence appends to the history. Evidence rows and redacted audit decisions commit or roll back together. Dry runs create neither the table nor any records. See the [Phase 7 format](PHASE_7_AUDIT.md).

## Schema version, lifecycle, and import history

The latest schema is version 1 in SQLite's `user_version`. Version 0 denotes the legacy local schema. The `db migrate` command upgrades the schema in a transaction, without reassigning assessment identifiers or reinterpreting existing observations. Inspection, import dry runs, and dashboard reads never migrate the schema.

Lifecycle state remains separate from the pinned scope binding. A version 1 assessment starts active, then may be completed or cancelled, then archived. The scope revision provides the owner. Completion, cancellation, and archival preserve observations and deny further evidence imports.

New version 1 imports store a batch identifier and summary alongside the existing evidence and audit tables. Newly persisted observations and per-record decisions reference the batch. Older records retain their current provenance without a batch reference. An exact retry is identified by the ordered, length-prefixed UTF-8 record fingerprint plus the assessment, pinned revision, evidence type, and applicable import options. A distinct batch retains each existing per-evidence duplicate rule. Evidence, batch summary, and audit writes are transactional.

History queries use bounded pages and scope results to the recorded operator. The original authorization audit gives assessment creation time when available. Verification uses SQLite checks without rewriting data. See the [Phase 9 audit](PHASE_9_AUDIT.md) for backup, recovery, cleanup, and command details.

## Proposed general assessment tables and relationships

| Table | Primary key and relationships | Important fields and indexes |
|---|---|---|
| `scans` | `scan_id` | Created, started, and finished timestamps, state, effective settings snapshot with sensitive values excluded, and a reference to the existing scope revision key. Index creation time for history. |
| `targets` | `target_id`, foreign key to `scans` | Target type, normalized value, and scope disposition. Unique on scan, type, and normalized value. |
| `subdomains` | `subdomain_id`, foreign key to `targets` | Normalized DNS name. Unique on target and name. |
| `hosts` | `host_id`, foreign key to `scans` | Canonical address and family. Unique on scan, address family, and address. |
| `ports` | `port_id`, foreign key to `hosts` | Transport protocol and port number. Unique on host, protocol, and port number. Port state belongs to observations. |
| `services` | `service_id`, foreign key to `ports` | Normalized service identity. Keep labels that are inferred distinguishable from confirmed labels. |
| `web_endpoints` | `endpoint_id`, foreign key to `scans` | Normalized scheme, authority host, and port. Unique on scan and origin. Different sites on the same IP remain distinct. |
| `discovered_paths` | `path_id`, foreign key to `web_endpoints` | Normalized path without credentials or sensitive query data. Unique on endpoint and path. |
| `observations` | `observation_id`, foreign key to `scans` | Source, observation time, stable source record identifier, classification, and evidence reference. Index by scan and observation time. Use typed foreign-key relationships to subjects when finalizing the schema. |
| `scan_tasks` | `task_id`, foreign key to `scans` | Stable work identifier, status, timestamps, and coverage. Unique on scan and work identifier. Index scan and status. |
| `scan_errors` | `error_id`, foreign keys to `scans` and optionally `scan_tasks` | Safe reason code, diagnostic summary, and time. Index scan and time. |
| `scope_decisions` | `decision_id`, foreign keys to `scans` and `scope_revisions` | Candidate identifier, approval or denial, reason code, and time. Index scan and time. |

## Integrity and reporting

- Preserve observations from different sources or times. Use an idempotency key for repeated imports from the same source.
- Enable foreign-key enforcement on database connections. Commit accepted evidence and its completion marker together so an interruption can be distinguished from a completed empty result.
- Keep completed, partial, skipped, failed, interrupted, and canceled states distinguishable. Retain coverage and evidence through restarts.
- Use SQLite as the proposed authoritative record. Produce per-stage JSON and report exports from a consistent snapshot. An exported artifact should carry the assessment ID and schema version.
- Decide identifier types, migration policy, retention, sensitive evidence storage, and concurrency behavior before finalizing the schema.

An illustrative assessment `scan_example_01` can reference scope revision `scope_01`, target `example.com`, and an endpoint `https://example.com:443`. A path observation for `/help` belongs to that endpoint. These are schema examples.

See [API design](API_DESIGN.md) for planned evidence contracts and [security](SECURITY.md) for audit requirements.
## Monitoring projection

Phase 16 introduces no schema version, migration, write endpoint or new table. It reads scoped audit rows, pinned approval deadlines and optional import batch summaries and rejection counts. A missing optional batch table leaves legacy audit and approval coverage intact. The [monitoring architecture](EVENT_MONITORING_ARCHITECTURE.md) describes the read model.
## Shared event journal

Phase 16B uses a separate opt-in SQLite file with application ID 0x41524345 and schema version 1. Initialization creates operational_events, notification_audit, and their indexes in one transaction. The assessment schema is unchanged. Dashboard journal connections use read-only SQLite mode, query-only protection and fixed bound queries. The CLI rejects an event journal that aliases the evidence database. [Shared operation history](SHARED_EVENT_HISTORY.md)
