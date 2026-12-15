type Decoder<T> = (value: unknown) => T

export const isAssessmentId = (value: string) => /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value)

function invalid(): never {
  throw new TypeError("Invalid dashboard response")
}

function object<S extends Record<string, Decoder<unknown>>>(shape: S): Decoder<{ [K in keyof S]: ReturnType<S[K]> }> {
  return (value) => {
    if (!value || typeof value !== "object" || Array.isArray(value)) return invalid()
    const input = value as Record<string, unknown>
    return Object.fromEntries(Object.entries(shape).map(([key, decode]) => [key, decode(input[key])])) as { [K in keyof S]: ReturnType<S[K]> }
  }
}

const array = <T>(decode: Decoder<T>): Decoder<T[]> => (value) =>
  Array.isArray(value) ? value.map(decode) : invalid()
const nullable = <T>(decode: Decoder<T>): Decoder<T | null> => (value) =>
  value === null ? null : decode(value)
const string: Decoder<string> = (value) => typeof value === "string" ? value : invalid()
const boolean: Decoder<boolean> = (value) => typeof value === "boolean" ? value : invalid()
const oneOf = <T extends string | number>(values: readonly T[]): Decoder<T> => (value) =>
  values.find((option) => option === value) ?? invalid()
const count: Decoder<number> = (value) =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : invalid()
const positive: Decoder<number> = (value) => count(value) > 0 ? Number(value) : invalid()
const uuid: Decoder<string> = (value) => typeof value === "string" && isAssessmentId(value) ? value : invalid()
export const isTimestamp = (value: string) => /T.*(?:Z|[+-]\d{2}:\d{2})$/.test(value) && Number.isFinite(Date.parse(value))
const timestamp: Decoder<string> = (value) => typeof value === "string" && isTimestamp(value) ? value : invalid()
const day: Decoder<string> = (value) => {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return invalid()
  const date = new Date(value)
  return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value ? value : invalid()
}

const context = { assessment_id: uuid, scope_id: uuid, revision: positive }
const pageFields = { page: positive, page_size: positive, total: count }
const scopeStatus: Decoder<"active" | "not_yet_valid" | "expired"> = (value) =>
  value === "active" || value === "not_yet_valid" || value === "expired" ? value : invalid()
const assessment = object({
  ...context,
  approved_at: timestamp,
  expires_at: timestamp,
  scope_status: scopeStatus,
  assessment_started_at: nullable(timestamp),
})

// Mirror the read endpoint's query allowlists. Unknown stored codes are redacted by FastAPI.
export const auditKinds = [
  "authorization", "scope_revision", "target", "dns", "peer", "redirect", "hostname_import", "http_import",
  "port_import", "directory_import", "cleanup",
] as const
export const auditDecisions = ["allowed", "denied", "unrecorded"] as const
export const auditReasons = [
  "accepted", "allowed", "assessment_acknowledged", "authorization_renewed", "conflicting_dns_evidence",
  "connection_failed", "connection_refused", "correction", "cross_origin_redirect", "dns_failed", "dns_timeout",
  "duplicate", "expired_approval", "hostname_not_in_assessment", "initial_approval", "invalid_answer",
  "invalid_destination", "invalid_hostname", "invalid_http_observation", "invalid_redirect", "invalid_target",
  "limit_reached", "missing_answers", "network_unreachable", "observation_outside_approval",
  "operator_acknowledgement_required", "outside_parent_domain", "outside_scope", "peer_mismatch", "reachable",
  "retention_cleanup", "scope_changed", "scope_revision_changed", "timeout", "tls_expired", "tls_invalid",
  "unapproved_address", "unapproved_destination", "unapproved_origin", "unverifiable_peer",
  "port_observation_accepted", "duplicate_port_observation", "directory_observation_accepted",
  "duplicate_directory_observation", "assessment_mismatch", "scope_revision_mismatch", "target_mismatch",
  "path_mismatch", "invalid_path", "invalid_target_url", "invalid_json", "missing_field", "unsupported_field",
  "invalid_directory_record", "invalid_port_record", "invalid_assessment_id", "invalid_schema_version",
  "invalid_scope_revision", "invalid_port", "invalid_protocol", "invalid_state", "invalid_source",
  "invalid_observed_at", "invalid_reported_status_code", "invalid_reported_content_length",
  "invalid_content_type", "invalid_evidence_ref",
] as const

function auditCode<T extends string>(known: readonly T[]): Decoder<T | "unrecognized"> {
  return (value) => {
    const code = string(value)
    return known.find((entry) => entry === code) ?? "unrecognized"
  }
}

const auditEvent = object({
  event_id: positive, occurred_at: timestamp, kind: auditCode(auditKinds), allowed: nullable(boolean), reason: auditCode(auditReasons),
})
export const decodeAuditPage = object({ ...context, ...pageFields, items: array(auditEvent) })

// Decode the fields used by this page. D3 also returns scope history and rules for later views.
export const decodeAssessmentPage = object({
  items: array(assessment), ...pageFields,
})
export const decodeOverview = object({
  ...context,
  assessment,
  scope: object({ pinned: object({ revision: positive, approved_at: timestamp, expires_at: timestamp, reason: string }) }),
  totals: object({
    accepted_hostnames: count, hostname_rejection_decisions: count, http_observations: count,
    hostnames_with_http: count, hostnames_without_http: count, audit_events: count,
  }),
  http_response_counts: object({ "1xx": count, "2xx": count, "3xx": count, "4xx": count, "5xx": count }),
  endpoint_outcomes: object({ reachable: count, unreachable: count, failed: count }),
  hostname_sources: array(object({ source: string, hostname_count: count })),
  daily_counts: array(object({ date: day, hostnames_first_seen: count, http_observations: count, audit_events: count })),
  recent_audit: array(auditEvent),
})

export const isCanonicalHostname = (value: string) => value.length <= 253 && !/^[\d.]+$/.test(value) &&
  value.split(".").every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?![\s\S])/.test(label))
export const isSourceLabel = (value: string) => /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}(?![\s\S])/.test(value)
const hostname: Decoder<string> = (value) => typeof value === "string" && isCanonicalHostname(value) ? value : invalid()
const accepted: Decoder<"accepted"> = (value) => value === "accepted" ? value : invalid()
const hostnameSummary = object({
  hostname, first_seen_at: timestamp, source_count: count, sources_preview: array(string), provenance_count: count,
  http_observation_count: count, latest_http_observed_at: nullable(timestamp), validation_decision: accepted,
})
export const httpSchemes = ["http", "https"] as const
export const httpOutcomes = ["reachable", "unreachable", "failed"] as const
export const tlsStatuses = ["valid", "invalid", "unknown", "not_applicable"] as const
export const statusFamilies = ["1xx", "2xx", "3xx", "4xx", "5xx"] as const
export const observationSortKeys = ["observed_at", "hostname", "http_status"] as const

const httpStatus: Decoder<number> = (value) => {
  const status = count(value)
  return status >= 100 && status <= 599 ? status : invalid()
}
const observationSummary = {
  observation_id: positive, hostname, scheme: oneOf(httpSchemes), outcome: oneOf(httpOutcomes),
  http_status: nullable(httpStatus), observed_at: timestamp,
}
const observation = object({
  ...observationSummary,
  port: oneOf([80, 443] as const), error_category: nullable(string), final_origin: nullable(string),
  imported_at: timestamp, source: nullable(string), tls_status: oneOf(tlsStatuses),
  metadata: object({
    content_type: nullable(string), tls_valid: nullable(boolean), tls_expires_at: nullable(timestamp),
    response_time_ms: nullable((value) => typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : invalid()),
  }),
})

export const decodeHostnamePage = object({ ...context, ...pageFields, items: array(hostnameSummary) })
export const decodeHostnameDetail = object({
  ...context,
  hostname: hostnameSummary,
  provenance: object({
    ...pageFields,
    items: array(object({ source: nullable(string), original_hostname: nullable(string), observed_at: timestamp })),
  }),
  // D5 displays the detail endpoint's HTTP evidence without opening target links.
  observations: object({
    ...pageFields,
    items: array(object(observationSummary)),
  }),
})
export const decodeObservationPage = object({ ...context, ...pageFields, items: array(observation) })

export type AssessmentSummary = ReturnType<typeof assessment>
export type AuditEvent = ReturnType<typeof auditEvent>
export type AuditQuery = {
  kind?: typeof auditKinds[number]
  decision?: typeof auditDecisions[number]
  reason?: typeof auditReasons[number]
  from?: string
  to?: string
  page: number
  page_size: number
  direction: "asc" | "desc"
}
export type OverviewResponse = ReturnType<typeof decodeOverview>
export type OverviewDays = 7 | 30 | 90
export type HostnameSummary = ReturnType<typeof hostnameSummary>
export type HostnameDetail = ReturnType<typeof decodeHostnameDetail>
export type HostnameQuery = {
  q?: string
  source?: string
  decision?: "accepted" | "rejected"
  has_observation?: boolean
  sort: "hostname" | "first_seen_at"
  direction: "asc" | "desc"
  page: number
  page_size: number
}
export type HostnameDetailQuery = { provenance_page: number; observation_page: number; page_size: number }
export type HTTPObservation = ReturnType<typeof observation>
export type ObservationQuery = {
  hostname?: string
  scheme?: HTTPObservation["scheme"]
  outcome?: HTTPObservation["outcome"]
  http_status?: number
  status_family?: typeof statusFamilies[number]
  tls_status?: HTTPObservation["tls_status"]
  from?: string
  to?: string
  sort: typeof observationSortKeys[number]
  direction: "asc" | "desc"
  page: number
  page_size: number
}
