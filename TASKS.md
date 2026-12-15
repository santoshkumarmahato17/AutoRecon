# AutoRecon tasks

## Phase 1

- [x] Create the Python 3.12 virtual environment, package structure, and Git repository.
- [x] Declare and install runtime and development dependencies.
- [x] Implement YAML settings, environment overrides, and application initialization.
- [x] Add application and assessment logging, custom exceptions, and directory utilities.
- [x] Add local executable version checks and a terminal availability table.
- [x] Document Windows and Linux setup and ignore local logs, results, and secrets.
- [x] Verify the Windows entry points, run Ruff, and pass the 23 offline tests.

## Phase 2

- [x] Add the Typer command group, Rich startup banner, help, version, and local tool status.
- [x] Integrate configuration selection and overrides with redacted display and validation.
- [x] Validate offline assessment inputs, dry runs, and report arguments.
- [x] Document exit codes and command availability.
- [x] Verify both Windows entry points, run Ruff and `pip check`, and pass the offline suite.

## Phase 3

- [x] Record the authorization, DNS evidence, redirect, and audit design decisions.
- [x] Store immutable operator-approved revisions and bind assessments to a revision.
- [x] Review target, DNS, peer, and redirect evidence offline and verify audit retention.
- [x] Distinguish offline DNS failure and timeout from empty evidence. Check selected addresses against peer observations and verify audit-write failure.
- [ ] Establish live connection-time enforcement and verify it independently of the offline evidence checks.

## Phase 4

- [x] Add scoped local hostname import with provenance, deduplication, transactional audit, and offline CLI checks.
- [ ] Automated passive discovery remains pending.

## Phase 5

See the [implementation audit](docs/PHASE_5_AUDIT.md) for the offline coverage and open live requirements.

- [x] Import supplied HTTP observations under the pinned scope and require earlier hostname acceptance.
- [x] Verify supplied address evidence and commit observations with redacted audit decisions.
- [ ] Live probing and transport enforcement remain pending.

## Phase 6

See the [implementation audit](docs/PHASE_6_AUDIT.md) for verified preflight behavior and outstanding requirements.

- [x] Verify offline isolation for the existing `ports` syntax check and general dry run.
- [x] Add a read-only `ports --dry-run` that checks authorization, the approval window, and the target against the pinned assessment revision.
- [ ] Port selection, authorized TCP execution, and live scan result persistence remain pending.

## Phase 6B

See the [offline port evidence audit](docs/PHASE_6B_AUDIT.md) for the import format, CLI, and storage rules.

- [x] Validate versioned local JSON Lines against an active assessment and its pinned scope.
- [x] Preview validation outcomes without writing evidence or audit events.
- [x] Persist unique reported observations and redacted audit decisions in one transaction.

## Phase 7

See the [offline directory evidence audit](docs/PHASE_7_AUDIT.md) for the import format, path validation, and limitations.

- [x] Import externally reported web-path evidence under an active assessment and its pinned scope.
- [x] Preview validation and duplicate decisions without writing evidence or audit events.
- [x] Persist unique observations with provenance and redacted audit decisions in one transaction.

## Phase 8

See the [bounded offline evidence audit](docs/PHASE_8_AUDIT.md) for limits, transaction guarantees, and benchmark methodology.

- [x] Stream bounded local input and keep worker results in input order.
- [x] Integrate the shared pipeline with hostname, HTTP, port, and directory evidence imports.
- [x] Keep database persistence and audit decisions on the caller thread in one transaction.

## Phase 9

See the [database management audit](docs/PHASE_9_AUDIT.md) for the capability inventory, command examples, migration, provenance, and retention.

- [ ] Verify the explicit schema migration, integrity checks, backup, and guarded restore.
- [ ] Verify owner-scoped assessment lifecycle, history, and cleanup.
- [ ] Verify transactional import history, evidence linkage, and exact retries.

## Phase 10

- [x] Export an owner-authorized assessment snapshot as JSON, CSV, HTML, and PDF.
- [x] Verify local report bundles and document coverage, classification, and redaction.

See the [Phase 10 audit](docs/PHASE_10_AUDIT.md).

## Phase 11

See the [release readiness audit](docs/PHASE_11_AUDIT.md), [operator guide](docs/OPERATOR_GUIDE.md), and [release notes](docs/RELEASE_NOTES.md).

## Phase 12

The [Intelligence Center guide](docs/INTELLIGENCE_CENTER.md) documents the eight dashboard views. The [Phase 12 audit](docs/PHASE_12_AUDIT.md) records verification, evidence limits, and follow-up work.

## Pending

Phase 13 asset inventory, graph relationships, and history are tracked in the [Phase 13 tasks](docs/PHASE_13_TASKS.md).

Phase 14 advanced analytics and comparison are tracked in the [Phase 14 tasks](docs/PHASE_14_TASKS.md).

Phase 15 report projection, export, and verification are tracked in the [Phase 15 tasks](docs/PHASE_15_TASKS.md).

- [ ] Reconcile the scaffold against the Phase 0 specifications when those files are available.
- [ ] Verify version checks with installed Subfinder, ProjectDiscovery HTTPX, and Nmap binaries.
- [ ] Verify installation and the test suite on Linux.
- [ ] Review Phase 3 before beginning Phase 4.
## Monitoring and external evidence

- Phase 16B extends event history with an optional CLI-written journal and a read-only dashboard projection.
- Phase 17 supports offline normalization of supplied Nmap, Subfinder and HTTPX evidence. Live execution remains outside the implementation.
