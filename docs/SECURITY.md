# Security requirements

Dashboard report generation uses the existing localhost GET and read-only SQLite controls. It validates report settings, limits evidence sections and rendered artifacts, and supplies fixed filenames. Renderers escape HTML and neutralize spreadsheet formulas. Verification reads user-selected files in the browser. [Report integrity](REPORT_INTEGRITY.md)

Analytics and historical comparison use the loopback dashboard's GET routes, exact frontend origin, SQLite read-only mode and column allowlist. Comparison resolves both assessment bindings inside one transaction. Time and threshold filters bind validated values. Issue examples link through redacted evidence and audit views. [Phase 14 audit](PHASE_14_AUDIT.md)

Asset intelligence uses the same localhost, origin, pinned revision, and read-only controls as the rest of the dashboard. Links use stored evidence or explicitly approved scope rules. SVG export writes plain text labels from the rendered page. Asset filters and evidence record links stay within bounded, validated GET projections. [Phase 13 audit](PHASE_13_AUDIT.md)

The Intelligence Center inherits the dashboard's fixed loopback listener, origin policy, read-only SQLite connection, and pinned assessment context. Its evidence response validates stored values before display, bounds pages, and omits raw audit payloads, database paths, and private export metadata. Asset relationships come from explicit scope entries and stored observations. [Dashboard security](DASHBOARD_SECURITY.md) · [Intelligence audit](PHASE_12_AUDIT.md)

Offline report exports enforce operator ownership and pinned assessment scope. Report fields
are projected and redacted, with format-specific escaping. See the [reporting audit](PHASE_10_AUDIT.md).

## Current behavior

Assessment commands are offline syntax and configuration checks. `tools` invokes fixed local version commands with timeouts and a limited child environment. Target text is absent from those command arguments. Configuration display redacts custom text and paths. Debug output shows exception categories and code locations.

Hostname import requires an existing, acknowledged assessment. The CLI also requires explicit acknowledgement for the import. The base must be in scope, and each saved hostname must be a strict subdomain of the base and allowed by the pinned revision. An expiry or audit-write failure rolls back the batch. Rejected raw values are omitted from SQLite. Audit events carry a reason and the assessment and revision references. Stored observations describe historical evidence. They grant no permissions.

HTTP observation import also requires a previously accepted hostname and an explicitly approved origin with the standard HTTP or HTTPS port. Reported responses require complete supplied DNS evidence and an observed peer matching the supplied expected address. Supplied final URLs must match the approved origin. The importer retains the origin only, omitting raw URL paths, queries, credentials, DNS addresses, and peers. Optional response metadata is untrusted printable text with size limits. Audit events omit the raw evidence and metadata.

## Mandatory policy for future target contact

1. **Validity.** Parse and normalize domain names, IPv4 and IPv6 addresses, CIDRs, and applicable URLs. Accept a CIDR only when its prefix and network boundary are valid. Syntax conveys no permission.
2. **Authorization.** Record the explicit acknowledgement, the approval reference, the approved activities, and the authorization window. An acknowledgement records the operator's assertion. Actual permission must exist independently.
3. **Scope.** Require a positive match against an approved scope revision. Apply exclusions before acceptance. Domain matching uses whole labels, with subdomains included only by explicit approval. A range must be fully contained in an approved range. Private or public addressing alone conveys no permission.
4. **Destination changes.** Require a scope decision for resolved IPv4 and IPv6 addresses and for any redirect destination. Unresolved or ambiguous destinations, mixed allowed and excluded answers, and scope changes that cannot be verified must fail closed. The future design must show that the destination assessed is the same destination used. Discoveries, aliases, and redirects confer no additional scope.
5. **Audit.** Record the assessment ID, scope revision, time, decision, and reason. Keep authorization references and evidence access restricted. Exclude credentials, sensitive headers, and URL query strings from routine diagnostics.

An operator can stop work, and a canceled or partial assessment must retain its true coverage state. Resource limits, timeouts, and scope checks are release requirements for any feature that contacts targets. Exploitation, credential brute-forcing, stealth, and evasion are outside the project requirements.

## Phase 3 design decisions

- The assessment operator confirms permission and acknowledges the approved boundaries. Only the recorded operator may revise the scope. This is a local identity assertion. AutoRecon does not verify a person's identity or legal ownership.
- Keep immutable numbered revisions with a previous revision reference, approval time, explicit acknowledgement, updated boundaries, and a reason. Each assessment keeps its original revision. Use an expiry time and treat the validity window as starting at approval and ending before expiry. Revocation remains a separate design decision.
- Match normalized domain labels, with subdomains explicitly opted in. Address permission is independent of domain approval. Every supplied A and AAAA answer must be valid and covered by an approved address range with exclusions taking precedence. Reject missing, malformed, or partially covered evidence. Reject scoped IPv6 literals and IPv4-mapped IPv6 addresses to avoid address-family ambiguity.
- Assess an observed peer against the same address evidence and approved scope. For a future live transport, validation must apply to the real destination immediately before contact and to the observed peer. An earlier lookup is insufficient to prevent DNS rebinding. The offline implementation makes no claim about live transport enforcement.
- Accept evidence for a redirect only within the same approved HTTP or HTTPS origin. Resolve relative references against the supplied source and consider scheme, hostname, and effective port. Reject cross-origin destinations, unsupported schemes, user information, and excluded hosts or addresses. Web origins use ASCII DNS names or canonical IP literals. Ambiguous hostname forms are rejected. The review does not issue or follow requests.
- Keep authorization, scope revision, target, DNS, peer, redirect, and cleanup events with UTC timestamps and stable reason codes. Store opaque references in audit events. Omit raw URLs, query strings, headers, credentials, and free-form notes. Keep the database in a directory with restricted access.
- Set audit retention to 90 days by default and make it configurable. Expiry makes events eligible for explicit cleanup. Cleanup reports the affected count and records it in the same transaction. Scope revisions and assessment bindings survive audit cleanup.

## Transport support

AutoRecon currently supports offline review of supplied DNS and connected-peer evidence. A lookup failure or timeout has a separate denial reason from an empty answer set. Missing or invalid peer evidence is denied. With an explicitly supplied expected address, the observed peer must match that address even if another peer was also present in the approved answer set.

| Configuration | Connection-time enforcement |
|---|---|
| Live DNS resolution and direct HTTP or TCP connections | Unsupported. AutoRecon has no live resolver or target transport. |
| Explicit or environment-configured proxies | Unsupported. The offline review observes neither the proxy nor its upstream peer. |
| Pooled or reused connections | Unsupported. The review cannot associate a live connection with an assessment scope revision. |
| Redirect following and credential forwarding | Unsupported. Only supplied redirect evidence is reviewed. |

An offline allow decision applies only to the evidence supplied. It does not prove how an address was resolved, how a connection was established, or that DNS rebinding was prevented.

The `ports` command checks target syntax offline. Its dry run additionally requires explicit acknowledgement and an existing assessment with an active approval. The check uses the pinned revision, including its exclusions, and writes no port evidence or audit rows. Hostname validation checks the approved domain rules without resolving the name. See the [Phase 6 audit](PHASE_6_AUDIT.md).

The `ports import` command requires operator acknowledgement, an existing assessment, and an active approval. Each record must name that assessment and pinned revision and match the approved scope after exclusions. An optional command target restricts the import further. Hostnames are checked against scope rules without DNS resolution. Port states remain externally reported claims.

The importer reads bounded local JSON Lines and accepts short labels for provenance. It treats evidence references as opaque identifiers and never opens their referenced artifacts. Rejected input stays out of evidence storage. Audit events retain stable codes and the selected assessment binding without raw targets, source labels, references, or record bodies. Dry runs require rollback-journal SQLite and leave the database and audit unchanged. See the [Phase 6B format and limitations](PHASE_6B_AUDIT.md).

The `directories import` command requires explicit acknowledgment and an active assessment approval. Each record must name the selected assessment and its pinned revision. The web origin and hostname or address must be in scope after exclusions. The importer checks URL and path syntax offline and rejects credentials, query strings, fragments, and ambiguous paths.

Accepted directory evidence retains the original URL and path, so treat the scope database as sensitive. The CLI summarizes decisions without showing record bodies. Audit events store the decision and assessment binding without URL, path, provenance, or response metadata. Evidence references are opaque labels. The importer opens no referenced artifacts and makes no DNS, HTTP, socket, or subprocess calls. See the [Phase 7 format and limitations](PHASE_7_AUDIT.md).

The bounded import pipeline limits input bytes, records, workers, and outstanding work before processing additional records. Workers perform offline record validation and receive no SQLite connection. The caller retains the pinned approval, ordered duplicate decisions, writes, and redacted audit. Input limits and unexpected worker failures abort the batch without exposing the evidence text. See the [Phase 8 resource and failure behavior](PHASE_8_AUDIT.md).

Phase 9 history and lifecycle commands check the assessment's recorded operator and require explicit acknowledgement. The operator UUID remains a local identity assertion. Restrict access to the SQLite file and backup artifacts through filesystem permissions. An assessment must still be active under its pinned approval before new evidence can be committed. A batch fingerprint detects retries and provides no source authentication.

Local database management keeps migration and recovery explicit. Restore validates the recovery snapshot and requires confirmation before replacing an existing destination. Cleanup previews eligible old, transient audit records and protects evidence, active assessments, lifecycle history, and provenance-linked records. Dashboard requests retain read-only access. See the [Phase 9 audit](PHASE_9_AUDIT.md).

See [testing](TESTING.md) for offline policy acceptance fixtures and the [database design](DATABASE.md) for stored fields.
## Monitoring security

Phase 16 uses the same IPv4 loopback middleware, read-only SQLite authorizer, pinned assessment bindings and text rendering as other dashboard projections. It excludes raw audit payloads, exception messages, request headers, evidence bodies and filesystem paths. Report outcome history remains in the originating browser tab. See [event monitoring](EVENT_MONITORING.md).
## Shared journal and tool evidence

Only the local CLI writes operational and lifecycle records. The journal stores fixed outcomes and error summaries and uses an internal digest of the configured assessment location. A journal write failure preserves the operation's real outcome. The offline tool evidence workflow reads bounded local files and performs no reconnaissance. [Shared history](SHARED_EVENT_HISTORY.md) · [Tool security model](TOOL_SECURITY_MODEL.md)

The Phase 17B preflight only opens an existing rollback-journal assessment database in read-only mode. It verifies explicitly supplied targets against the active pinned approval and never probes the target or starts a tool. A preflight result grants no separate authorization. [Preflight verification boundaries](TOOL_EXECUTION_LIFECYCLE.md)
