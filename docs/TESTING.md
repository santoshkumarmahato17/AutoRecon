# AutoRecon testing plan

Phase 15 tests use disposable databases and synthetic evidence to cover report types, previews, provenance, scoped comparisons, export formats, snapshot preconditions, redaction, and artifact verification. Browser tests use the existing localhost workflow fixture. [Phase 15 audit](PHASE_15_AUDIT.md)

Phase 14 analytics and historical comparison use synthetic SQLite fixtures to check pinned scope, UTC filtering, age classifications, quality rules, compatible and incompatible scope, and bounded pagination. Production browser smoke runs against a disposable database. [Phase 14 audit](PHASE_14_AUDIT.md)

Phase 13 asset tests use disposable SQLite fixtures for extraction, deduplication, provenance, conflicts, history, search, limits, and scope isolation. The existing production browser smoke opens a real asset and follows its evidence link. Playwright tests graph controls and SVG download at mobile and desktop widths. [Phase 13 audit](PHASE_13_AUDIT.md)

Phase 12 tests extend the dashboard SQLite fixtures with legacy and migrated evidence, scoped filters, redaction, and byte-level read-only checks. The frontend tests verify the derived views, and `dashboard/tests/intelligence.spec.ts` exercises all eight views at desktop and mobile widths with synthetic loopback responses. Set `PLAYWRIGHT_CAPTURE=1` to record browser screenshots. [Phase 12 audit](PHASE_12_AUDIT.md)

Phase 10 reporting tests cover owner and assessment isolation, database immutability, report
integrity, HTML and PDF escaping, CSV formulas, long text, and rendering failure cleanup.

## Verified baseline

The Phase 2 verification on Windows with Python 3.12.10 recorded 64 passing offline tests, successful Ruff lint and formatting checks, and a successful dependency check.

Phase 3 verification on the same environment recorded 113 passing offline tests, including 49 scope and audit cases. After adding local hostname import, 119 offline tests passed. A smoke test with the installed CLI verified a read-only dry run and an import with one acceptance, one rejection, and one duplicate.

After adding HTTP evidence import, 137 offline tests passed. The HTTP import fixtures cover reported successes and failures, inherited scope, missing hostname evidence, mixed addresses, exact peer matching, redirect review, audit rollback, and a read-only CLI dry run. They block DNS, HTTP, connection, and subprocess calls.

| Test suite | Current coverage |
|---|---|
| `tests/test_cli.py` | Startup, help, version, command registration, exit codes, argument errors, redaction, configuration precedence, offline port preflight and general dry-run isolation, and mocked version checks. The port dry run covers acknowledgement, expired and unknown assessments, pinned revisions, excluded ranges, and unchanged database bytes. |
| `tests/test_config.py` | Built-in and YAML defaults, selected files, environment and CLI overrides, validation, and error redaction. |
| `tests/test_infrastructure.py` | Logging, shared exceptions, unique result directories, and confined paths. |
| `tests/test_tool_checker.py` | Missing executables, controlled local lookup, mocked version output, timeouts, and failure handling. |
| `tests/test_scope_review.py` | Scope approval, immutable revisions, reassessment, expiry, domain and network boundaries, offline DNS and peer evidence, redirects, audit redaction, and retention rollback. |
| `tests/test_hostname_import.py` | Scope and base-domain matching, lookalikes, pinned revisions, duplicate provenance, expiry and write-error rollback, file limits, and a read-only CLI dry run. |
| `tests/test_http_observation_import.py` | Reported HTTP statuses and reachability, accepted-hostname restrictions, scope and peer decisions, redacted persistence, offline CLI behavior, and a fresh-interpreter check for import-time network and process activity. |

The Phase 6B tests in `tests/test_port_observation_import.py` cover local JSON Lines parsing and limits, explicit acknowledgement, assessment and revision binding, target scope and exclusions, timestamps, duplicate evidence, redacted audit decisions, transaction rollback, dry-run database hashes, and isolation from network and subprocess calls.

The Phase 7 tests in `tests/test_directory_observation_import.py` cover scoped directory imports, strict JSON Lines validation, URL and path ambiguity, missing and reported statuses, provenance, duplicates, dry-run database hashes, audit redaction, rollback, assessment isolation, and guards against DNS, HTTP, socket, and subprocess calls.

The Phase 8 checks in `tests/test_evidence_concurrency.py` and `tests/test_evidence_file.py` exercise bounded submission, input ordering, cancellation of queued work, streamed file limits, and sanitized failures. The existing evidence suites continue to cover authorization, the pinned scope, redacted audit, and atomic rollback. The [Phase 8 audit](PHASE_8_AUDIT.md) records the repeatable synthetic import benchmark.

Phase 9 checks use disposable databases for migrations, integrity, SQLite snapshots, recovery, assessment lifecycle, scoped history, audit cleanup, and import retries. Dry-run and verification tests check that the database remains unchanged. Use temporary files for restore tests. See the [Phase 9 audit](PHASE_9_AUDIT.md) for verification results.

Run these checks with the project virtual environment active.

```shell
python -m pytest -v
python -m ruff check .
python -m ruff format --check autorecon tests
python -m pip check
```

Linux verification and local version checks with installed external binaries remain pending.

## Offline scope review checks

Use synthetic A and AAAA answers and observed-peer values to exercise the policy without network calls. Required cases include acknowledgement and operator ownership, revision pinning, expiry, exclusion precedence, mixed DNS answers, an unexpected peer, redirect scheme and origin rejection, omission of raw sensitive inputs from audit events, and explicit retention cleanup.

The latest cases exercise reported DNS failure and timeout, conflicting answer evidence, exact selected-address matching for IPv4 and IPv6, an observed address that differs from the selected one, missing or malformed peer evidence, and rollback when a peer decision cannot be audited.

These fixtures exercise evidence decisions. They cannot establish connection-time enforcement or prove prevention of DNS rebinding on a live transport.

## Planned acceptance checks

| Area | Acceptance evidence |
|---|---|
| Authorization and scope | Offline fixtures cover missing acknowledgement, expired or revoked approval, exclusion precedence, exact domain matching, explicit subdomain approval, IPv4 and IPv6 boundaries, and complete CIDR containment. |
| DNS and redirects | Supplied fixtures cover missing or mixed address answers, changed destinations, excluded redirect destinations, and policy denials without network calls. |
| Audit | Policy fixtures preserve safe reason codes and scope revision references. Redaction checks protect secret inputs. |
| Interruption and storage | Temporary repositories distinguish completed from incomplete work. Reimporting the same evidence produces no additional observation, and distinct evidence survives restart. |
| Reporting | HTML, Markdown, and JSON use the same snapshot and agree on totals and coverage. Exercise escaped untrusted text and completed zero findings versus unavailable evidence. |
| Release | Verify clean installation and the supported platforms. Use offline fixtures and controlled, explicitly approved environments for any future integration verification. |

See the [PRD](PRD.md) for product acceptance and [security](SECURITY.md) for scope requirements.
## Notification monitoring regression checks

`tests/test_dashboard_monitoring.py` covers replay and rule identity, bounded filtering and pagination, read-only origin enforcement, deadlines, lifecycle, readiness and configuration precedence. Dashboard unit tests cover filtering, pagination, details, empty/error states, and the visibility-aware timer with a slow request. The Playwright monitoring test covers the mobile drawer and timeline ordering.
## Shared events and offline tool adapters

The shared event tests cover maintenance outcomes, a confirmed import rollback, replay deduplication, journal failure isolation, safe diagnostics and lifecycle transitions. The adapter tests use disposable scoped XML and JSON fixtures to check supported formats, provenance, dry run, and GET-only tool status.
