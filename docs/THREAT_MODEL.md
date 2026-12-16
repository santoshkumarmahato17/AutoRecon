# Threat model

## Assets

- Assessment scope revisions and approval windows.
- Evidence database and raw immutable observations.
- Audit events and shared operation journal.
- Reports, export manifests, backups, and restore artifacts.
- Local operator identity assertions.
- Dashboard content and browser sessions.

## Trust boundaries

- Local filesystem to SQLite and evidence import files.
- CLI/operator acknowledgement to stored approval state.
- Supplied evidence to the scope-policy engine.
- Read-only dashboard API to SQLite.
- Browser origin to loopback API.
- External tool version-check process to the local operating system.

## Entry points

- Typer CLI commands and YAML/environment configuration.
- Local evidence files and offline tool output files.
- FastAPI GET routes on IPv4 loopback.
- React dashboard and CSV/report exports.
- SQLite backup and restore commands.

## Threat actors

- Malicious local operator or process.
- Host with untrusted evidence files.
- Browser origin or script attempting cross-origin access.
- Compromised external executable.
- Corrupt or malicious SQLite database.

## Scenarios and mitigations

| Scenario | Mitigation | Residual risk |
|---|---|---|
| Evidence outside scope | Pinned revision, exclusions-first policy, and active approval checks | No live DNS rebinding protection because live transport is unsupported |
| Scope revision silently changed | Immutable numbered revisions and assessment pinning | Local filesystem and SQLite access are trusted |
| Expired approval | Approval-window validation at import and review boundaries | Long-running operations revalidate during evidence normalization |
| SQL injection | Parameterized SQL and fixed dashboard templates | Malicious SQLite database remains within local trust boundary |
| Dashboard mutation/arbitrary command | GET-only API, SQLite read-only/authorizer/query-only, no command routes | Local process can bypass HTTP and invoke CLI directly |
| Stored/script XSS | React text rendering and escaped report output | Third-party browser or dependency compromise remains possible |
| CSV formula injection | Formula and control-character prefix neutralization | Spreadsheet interpreters retain inherent import risk |
| Path traversal | Local regular-file checks and resolved local paths | Operator with filesystem privilege can replace local files |
| External tool abuse | Version checks use fixed arguments, stripped environment, timeout, and no target values | PATH executable is locally trusted; offline parsers still use bounded input |
| Audit tampering | SQLite foreign keys and verification checks | No cryptographic journal chain or external append-only sink |
| Backup abuse | Snapshot verification, rollback-journal requirement, confirmation for replacement | Backup confidentiality depends on filesystem permissions |
| Dependency compromise | Narrow dependency ranges and lockfiles | Registry and maintainer trust remain supply-chain risks |

## Residual risks

- Operator identity is a local UUID assertion, not an authenticated person or certificate.
- The dashboard is loopback-only but no OS account separation or user login is provided.
- Live DNS, redirects, peer validation, target transport, and process orchestration are intentionally unsupported.
- Audit log integrity is not externally anchored.
- Release package signing and Windows installer signing are not implemented.
