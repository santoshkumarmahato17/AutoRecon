# Internal API design

## Current interfaces

| Interface | Contract |
|---|---|
| `autorecon.main:app` | Public console entry point. `python -m autorecon` calls the same Typer application. |
| `load_settings(config_path=None, *, overrides=None, environ=None) -> Settings` | Load one YAML settings file and merge known environment and CLI fields. Return a frozen Pydantic model. Raise `ConfigurationError` on invalid settings. `environ` permits isolated tests. |
| `command_settings(ctx, ...)` | Translate root and command-local options into arguments for `load_settings`. A command-local option wins when both forms are supplied. |
| `check_tools(timeout=5.0) -> list[ToolResult]` | Return one typed version check per known binary. Preserve missing, timeout, failed, unrecognized, and available outcomes. |
| `validate_directory(path) -> Path` | Resolve a local directory candidate and validate the nearest existing parent without creating files. |
| `configure_logging(logs_dir, level)` and `get_scan_logger(logs_dir, scan_id)` | Configure the AutoRecon logger or the per-assessment logger helper. No CLI assessment run currently calls the per-assessment helper. |

## Configuration and CLI behavior

File selection proceeds from a command-local `--config` to the root `--config`, `AUTORECON_CONFIG`, then an optional `config/default.yaml` in the working directory. Explicit files must be readable local YAML files. Relative paths use the working directory.

Setting precedence proceeds from command-local CLI options to root CLI options, recognized `AUTORECON_*` environment variables, YAML values, then built-in defaults. Overrides are in memory. Custom text and path values are redacted by `config show`. Version output uses package metadata.

Exit code `0` means success, `1` an operational error, `2` invalid arguments or configuration, and `3` a reserved operation that is unavailable. Root `--debug` adds error categories and code locations.

## Offline scope review

`ScopeRules` holds normalized domain and address inclusions and exclusions plus explicitly approved web origins. `ScopeReview(path, retention_days=90)` stores approval revisions and audit events at a local SQLite path.

| Method | Contract |
|---|---|
| `approve`, `revise` | Record explicit operator acknowledgement, expiry, and immutable boundaries. Revisions require the expected previous revision number and a typed reason. |
| `open_assessment` | Require the operator's acknowledgement of the current revision and pin the returned assessment ID to that revision. |
| `review_target`, `review_redirect` | Review caller-supplied target or redirect evidence and return an allow or deny outcome with a stable reason. |
| `review_dns(assessment_id, host, answers, *, failure=None)` | Review supplied addresses or a reported failure. `dns_failed` and `dns_timeout` require an empty answer sequence. An empty sequence without a failure status, or conflicting answers and failure status, is denied with a distinct reason. |
| `review_peer(assessment_id, host, answers, observed_ip, *, expected_ip=None)` | Check the supplied observation against the reviewed answer set. When an expected address is supplied, it must be in the set and the observation must match it. Without one, the decision checks membership only. Missing or invalid peer evidence is denied. |
| `audit_events`, `cleanup_audit` | Read metadata-only events or explicitly remove events older than the configured retention. Cleanup returns the affected count and records it transactionally. |
| `validate_hostname_parent(assessment_id, parent)` | Check the base domain and active assessment for a dry run. Use `ScopeReview(path, read_only=True)` to avoid schema or audit writes. |
| `import_hostnames(assessment_id, parent, hostnames, source=..., max_accepted=1000)` | Validate every supplied hostname against the pinned revision and base domain. Save accepted evidence and redacted audit decisions together. Return counts after commit. |
| `hostname_observations(assessment_id)` | Read historical provenance and timestamps for accepted hostname observations, including their scope revision. |
| `import_http_observations(assessment_id, parent, records, source=...)` | Review local JSON Lines records against the same assessment's accepted hostnames, pinned scope, and supplied DNS and peer evidence. Append accepted evidence and audit decisions together. |
| `http_observations(assessment_id)` | Read the stored observations, retained metadata, and original scope revision. |

These methods issue no DNS lookups or requests. Callers supply all evidence. A peer-evidence decision does not establish whether a real socket enforced the decision. Audit entries contain event kind, UTC time, opaque identifiers, outcome, and reason. A decision is returned only after its audit write succeeds.

HTTP records use `hostname`, `scheme`, `outcome`, and timezone-aware `observed_at`. Reported responses require `http_status`, `dns_answers`, `expected_ip`, and `observed_peer`. HTTP error statuses still indicate a reported response. Use `unreachable` for `connection_refused` or `network_unreachable`. Use `failed` for other supplied errors, including DNS failures, timeouts, and TLS errors. Without address evidence those outcomes remain caller reports. Optional `final_url` is reviewed without following it. Optional `metadata` supports title, server, content type, TLS validity and expiry, and response time.

## Planned data contracts

| Contract | Proposed data and properties |
|---|---|
| Target | Original input kept where appropriate, normalized identity, and type. Parsing is an offline operation. |
| Activity authorization | Permissions for future live activities and their provenance. The offline scope review records the operator and expiry. |
| Observation | Subject identity, source, observed time, evidence reference, and confidence or coverage state. |
| Assessment snapshot | Assessment ID, recorded scope, status, coverage, observations, and errors taken from one consistent view. |

These are requirements for future interfaces. Their names, fields, exception mapping, and serialization are subject to design review. See [security](SECURITY.md) and the [database design](DATABASE.md).
## Notification Center

The [dashboard API appendix](DASHBOARD_API.md#monitoring) documents the GET-only monitoring projection and rule catalogue.
