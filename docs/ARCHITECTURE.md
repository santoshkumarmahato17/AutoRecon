# AutoRecon architecture

Phase 15 extends the Phase 10 report renderers with dashboard previews and exports over the existing asset and analytics projections. A read-only snapshot binds the sections, report parameters and comparison revisions before the renderer creates an artifact and manifest. [Evidence intelligence architecture](EVIDENCE_INTELLIGENCE_ARCHITECTURE.md)

Phase 14 adds advanced analytics and historical comparison to the existing dashboard. Both projections reuse assessment-bound, read-only SQLite snapshots, validated evidence, and recorded import provenance. [Analytics architecture](ANALYTICS_ARCHITECTURE.md)

Phase 13 uses the Phase 12 scoped evidence reads to derive paginated asset inventory, provenance links, and history at request time. The existing graph route consumes the same projections and exports its visible SVG using text nodes. [Asset intelligence architecture](ASSET_INTELLIGENCE_ARCHITECTURE.md)

Phase 12 extends the existing dashboard shell and SQLite read transaction with intelligence, paginated evidence, and system health projections. The frontend assembles derived views from these projections using the existing API client and chart components. [Visualization architecture](DASHBOARD_VISUALIZATION_ARCHITECTURE.md)

The [reporting subsystem](PHASE_10_AUDIT.md) reads one authorized SQLite snapshot and releases
the transaction before rendering. JSON, CSV, HTML, and PDF consume the same representation.

## Implemented components

Both entry points load the same Typer application. The root callback prints the Rich startup screen and prepares local directories when invoked without a subcommand. Commands share configuration resolution and error presentation. Assessment command placeholders perform local validation. The external tool checker is isolated in its own module and invokes local version commands.

```mermaid
flowchart TD
    Entry["autorecon or python -m autorecon"] --> CLI["Typer command registration"]
    CLI --> Startup["Rich startup and application logging"]
    CLI --> Commands["Command handlers"]
    Startup --> Config["YAML and Pydantic settings"]
    Commands --> Config
    Startup --> Paths["Local directory utilities"]
    Commands --> Preflight["Offline syntax and path validation"]
    Preflight --> Paths
    Commands --> HostnameImport["Local hostname file import"]
    HostnameImport --> ScopeReview["Pinned scope review and SQLite evidence"]
    Commands --> HTTPImport["Local HTTP observation import"]
    HTTPImport --> ScopeReview
    Commands --> PortImport["Local port evidence import"]
    PortImport --> ScopeReview
    Commands --> DirectoryImport["Local directory evidence import"]
    DirectoryImport --> ScopeReview
    Commands --> Database["Local database management and history"]
    Database --> ScopeReview
    Commands --> Tools["Local executable version checks"]
    Commands --> Errors["Exit code and diagnostic presentation"]
```

## Phase 3 policy boundary

Keep CLI presentation, policy, evidence processing, storage, and report rendering in distinct components. Policy owns scope decisions. Typed domain models represent approvals, assets, endpoints, and observations. Evidence processing normalizes and deduplicates observations while preserving provenance. The repository owns persistence and history. Reporting reads a consistent assessment snapshot.

The offline scope review separates policy evaluation from SQLite storage. The storage layer binds each assessment to an immutable scope revision, records decisions, and performs explicit audit cleanup. The policy layer evaluates supplied target, DNS, observed-peer, and redirect evidence. The CLI retains its offline preflight behavior. Reporting and the general assessment repository remain planned.

```mermaid
flowchart TD
    Approval["Engagement approval and scope revision"] --> Policy["Authorization and scope policy"]
    Candidate["Supplied target, DNS, peer or redirect evidence"] --> Policy
    Policy --> Decision["Decision with reason and scope revision"]
    Decision --> Audit["SQLite audit event"]
    Approval --> Archive["SQLite scope revision and assessment binding"]
    Archive --> Policy
```

Evidence comes from the caller or an offline fixture. The review can compare a supplied peer with a caller-selected address from the same scoped answer set, and records the outcome before it returns. The review has no live resolver or network transport. It provides no proxy, pooling, redirect following, or connection-time verification. The original design also reserves resource limits, execution state, and cancellation for later phases. See [module responsibilities](MODULES.md), [security](SECURITY.md), and the [persistence design](DATABASE.md).

## Hostname evidence import

The CLI reads bounded records from a local UTF-8 file. The scope store loads the assessment's immutable revision, evaluates each normalized hostname, and commits accepted observations with audit decisions in one transaction. Dry-run preflight reads the existing scope database in read-only mode. The local tool checker stays separate from import.

HTTP observation import reuses the read-only assessment preflight and file reader. The store checks that a hostname was previously accepted in the same assessment before reviewing its supplied origin and address evidence. Accepted observations and redacted audit decisions commit together. HTTPX remains a separate version check. There is no HTTP transport, request scheduler, or rate-limiting runtime in this importer.

## Port preflight

The `ports --target` command uses the shared CLI preflight to validate hostname, IP, or CIDR syntax and load local settings. The syntax-only invocation ends with exit code `3` for valid inputs. In dry-run mode, the command opens the existing scope database read-only and delegates the active approval and target check to `ScopeReview`. The command reports the pinned revision on success. The Nmap integration is a separate local version check through `tools`. See the [Phase 6 audit](PHASE_6_AUDIT.md).

## Offline port evidence import

`ports import` uses the shared CLI settings, error handling, and bounded local file reader. The port observation model validates each versioned record. `ScopeReview` checks the active approval, assessment binding, pinned revision, target, and exclusions before the observation can be accepted. An optional command target narrows the import to one in-scope hostname or IP address.

The CLI reports new valid records, duplicates, rejections by reason, and counts by reported port state. The dry run opens SQLite read-only and previews the decisions. A real import stores unique observations and redacted audit decisions in one transaction. See the [Phase 6B format and usage](PHASE_6B_AUDIT.md) and [SQLite model](DATABASE.md#imported-port-evidence).

## Offline directory evidence import

`directories import` uses the existing CLI settings and bounded local file reader. The model validates versioned records and their supplied web paths. `ScopeReview` checks the active approval, assessment binding, pinned revision, and exact web origin with the existing scope policy. The import stores the original URL and path alongside their validated representations, and computes a classification from the supplied HTTP status.

Dry runs open SQLite read-only. A real import writes new observations and redacted audit decisions in one transaction. The CLI summarizes new observations by reported classification, source labels, duplicates, and rejection reasons. The existing `directories --target URL` syntax check and the read-only dashboard retain their interfaces. See the [Phase 7 format and usage](PHASE_7_AUDIT.md) and [SQLite model](DATABASE.md#imported-directory-evidence).

## Bounded offline evidence processing

The import commands stream local evidence into a shared ordered processing stage. Hostname validation and JSON record parsing can use a bounded thread pool. One worker runs the same operations directly. The queue counts both running tasks and results still waiting for the caller. The caller consumes results in input order and pulls additional records only as capacity becomes available.

The caller owns scope approval, database-dependent decisions, duplicate handling, observation writes, and redacted audit writes. Each real import still uses one SQLite transaction. Input or worker failures unwind it with any queued work cancelled. Existing dry-run behavior is preserved for each command. See the [Phase 8 audit](PHASE_8_AUDIT.md).

## Database management and assessment history

The existing assessment row remains the authoritative link between an assessment UUID and its pinned scope revision. Phase 9 adds lifecycle and import history to that local database. The scope repository checks lifecycle state on the same connection and within the same write transaction that commits evidence. Validation workers continue to process bounded records without SQLite access. This keeps lifecycle transitions, observation rows, import summaries, and audit decisions consistent with the assessment binding.

Database administration uses the existing Typer application and explicit local operations. Read-only inspection does not run migrations. Backups use SQLite snapshots. Restore requires an explicit command and protects an existing destination. The dashboard retains its read-only API and does not expose database administration. See the [Phase 9 audit](PHASE_9_AUDIT.md) and [database design](DATABASE.md).
## Notification monitoring

Phase 16 projects existing assessment, audit and import records through the read-only dashboard database connection. It keeps typed source references and bounded query windows instead of adding a persistent event queue. See the [event monitoring architecture](EVENT_MONITORING_ARCHITECTURE.md).
## Shared history and tool adapters

CLI operations publish fixed events into a separate SQLite journal after their own transaction boundaries. The dashboard reads and merges that history. Offline adapters normalize supplied tool data for the existing importers, which remain responsible for evidence writes. [Shared history](SHARED_EVENT_HISTORY.md) · [Tool integration plan](PHASE_17_IMPLEMENTATION_PLAN.md)

Phase 17B adds a read-only target preflight to the existing evidence CLI. It uses the assessment's pinned approval and retained hostname findings, then rechecks the approval before reporting an offline result. [Tool evidence lifecycle](TOOL_EXECUTION_LIFECYCLE.md)
