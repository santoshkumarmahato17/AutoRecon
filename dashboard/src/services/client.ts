import { auditDecisions, auditKinds, auditReasons, decodeAssessmentPage, decodeAuditPage, decodeHostnameDetail, decodeHostnamePage, decodeObservationPage, decodeOverview, httpOutcomes, httpSchemes, isAssessmentId, isCanonicalHostname, isSourceLabel, isTimestamp, observationSortKeys, statusFamilies, tlsStatuses } from "./contracts"
import type { AssessmentSummary, AuditQuery, HostnameDetailQuery, HostnameQuery, ObservationQuery, OverviewDays } from "./contracts"
import { localApiOrigin } from "./apiAddress"

const messages = {
  configuration: "Set the dashboard API address to a 127.0.0.1 HTTP endpoint with an explicit port.",
  network: "Could not reach the local dashboard backend. Check that it is running and allows this frontend origin.",
  http: "The local backend could not complete the request. Check that its assessment database is available.",
  invalid: "The local backend returned an unexpected response.",
  timeout: "The local backend took too long to respond. Try again.",
  query: "Check the request filters before trying again.",
  snapshot: "Evidence changed since the preview. Refresh the report preview before exporting.",
}

export class DashboardApiError extends Error {
  constructor(readonly kind: keyof typeof messages) {
    super(messages[kind])
    this.name = "DashboardApiError"
  }
}

type AssessmentContext = Pick<AssessmentSummary, "assessment_id" | "scope_id" | "revision">

function sameContext(expected: AssessmentContext, received: AssessmentContext) {
  return expected.assessment_id === received.assessment_id && expected.scope_id === received.scope_id && expected.revision === received.revision
}

function assessmentPath(assessment: AssessmentContext) {
  if (!isAssessmentId(assessment.assessment_id)) throw new DashboardApiError("query")
  return `/api/assessments/${assessment.assessment_id}`
}

function paged(page: number, size: number) {
  if (!Number.isInteger(page) || page < 1 || page > 10000 || !Number.isInteger(size) || size < 1 || size > 100) {
    throw new DashboardApiError("query")
  }
}

function matchesPage(result: { page: number; page_size: number; items: unknown[]; total: number }, page: number, size: number) {
  return result.page === page && result.page_size === size &&
    result.items.length === Math.max(0, Math.min(size, result.total - (page - 1) * size))
}

const maxTimeWindow = 366 * 86400000

export function validEvidenceTimeRange(from: string | undefined, to: string | undefined) {
  if ((from !== undefined && !isTimestamp(from)) || (to !== undefined && !isTimestamp(to))) return false
  if (from === undefined && to === undefined) return true
  const start = from === undefined ? Date.parse(to ?? "") - maxTimeWindow : Date.parse(from)
  const end = to === undefined ? start + maxTimeWindow : Date.parse(to)
  return start >= Date.parse("0001-01-01T00:00:00Z") && end <= Date.parse("9999-12-31T23:59:59.999Z") &&
    end > start && end - start <= maxTimeWindow
}

export function createDashboardClient(base = import.meta.env.VITE_API_BASE_URL, timeoutMs = 8000) {
  const origin = localApiOrigin(base)
  async function get<T>(path: string, decode: (data: unknown) => T, signal: AbortSignal): Promise<T> {
    if (!origin) throw new DashboardApiError("configuration")

    const controller = new AbortController()
    const cancel = () => controller.abort()
    let timedOut = false
    const timer = setTimeout(() => {
      timedOut = true
      controller.abort()
    }, timeoutMs)
    signal.addEventListener("abort", cancel, { once: true })
    if (signal.aborted) cancel()
    const checkCancellation = () => {
      if (timedOut) throw new DashboardApiError("timeout")
      signal.throwIfAborted()
    }
    try {
      checkCancellation()
      const response = await fetch(`${origin}${path}`, {
        method: "GET", credentials: "omit", redirect: "error", cache: "no-store",
        referrerPolicy: "no-referrer", signal: controller.signal,
      })
      checkCancellation()
      if (response.status === 409 && /^\/api\/intelligence\/[^/]+\/report(?:\?|$)/.test(path)) {
        throw new DashboardApiError("snapshot")
      }
      if (!response.ok) throw new DashboardApiError("http")
      try {
        const body: unknown = await response.json()
        checkCancellation()
        return decode(body)
      } catch {
        checkCancellation()
        throw new DashboardApiError("invalid")
      }
    } catch (error) {
      checkCancellation()
      if (error instanceof DashboardApiError) throw error
      throw new DashboardApiError("network")
    } finally {
      clearTimeout(timer)
      signal.removeEventListener("abort", cancel)
    }
  }

  return {
    toolIntegrations<T>(decode: (data: unknown) => T, signal: AbortSignal) {
      return get("/api/tool-integrations", decode, signal)
    },
    monitoring<T>(parameters: URLSearchParams, decode: (data: unknown) => T, signal: AbortSignal) {
      return get(`/api/events?${parameters}`, decode, signal)
    },
    intelligenceRead<T>(path: string, decode: (data: unknown) => T, signal: AbortSignal) {
      const location = path.split("?", 1)[0]
      if (location !== "/api/system/health") {
        const match = /^\/api\/intelligence\/([^/]+)(?:\/(?:evidence|analytics|comparison|report|assets(?:\/[0-9a-f]{64}(?:\/history)?)?))?$/.exec(location)
        if (!match || !isAssessmentId(match[1])) throw new DashboardApiError("query")
      }
      return get(path, decode, signal)
    },
    async assessments(signal: AbortSignal) {
      const pageSize = 100
      const assessments = new Map<string, AssessmentSummary>()
      for (let page = 1; page <= 10_000; page++) {
        const result = await get(`/api/assessments?page=${page}&page_size=${pageSize}`, decodeAssessmentPage, signal)
        if (result.page !== page || result.page_size !== pageSize || result.items.length > pageSize) throw new DashboardApiError("invalid")
        for (const item of result.items) assessments.set(item.assessment_id, item)
        if (page * pageSize >= result.total) return [...assessments.values()]
      }
      throw new DashboardApiError("invalid")
    },
    async overview(assessment: AssessmentSummary, days: OverviewDays, signal: AbortSignal) {
      const result = await get(`${assessmentPath(assessment)}/overview?days=${days}`, decodeOverview, signal)
      if (!sameContext(assessment, result) || !sameContext(assessment, result.assessment) || result.scope.pinned.revision !== assessment.revision) {
        throw new DashboardApiError("invalid")
      }
      return result
    },
    async hostnames(assessment: AssessmentSummary, query: HostnameQuery, signal: AbortSignal) {
      const { q, source, decision, has_observation, sort, direction, page, page_size } = query
      paged(page, page_size)
      if ((q !== undefined && (!q || [...q].length > 253 || /[\u0000-\u001f\u007f]/.test(q))) ||
          (source !== undefined && !isSourceLabel(source)) ||
          (decision !== undefined && decision !== "accepted" && decision !== "rejected") ||
          (has_observation !== undefined && typeof has_observation !== "boolean") ||
          (sort !== "hostname" && sort !== "first_seen_at") || (direction !== "asc" && direction !== "desc")) {
        throw new DashboardApiError("query")
      }
      const params = new URLSearchParams({ page: String(page), page_size: String(page_size), sort, direction })
      if (q) params.set("q", q)
      if (source) params.set("source", source)
      if (decision) params.set("decision", decision)
      if (has_observation !== undefined) params.set("has_observation", String(has_observation))
      const result = await get(`${assessmentPath(assessment)}/hostnames?${params}`, decodeHostnamePage, signal)
      if (!sameContext(assessment, result) || !matchesPage(result, page, page_size) ||
          new Set(result.items.map((item) => item.hostname)).size !== result.items.length ||
          (decision === "rejected" && result.total !== 0) ||
          (has_observation !== undefined && result.items.some((item) => (item.http_observation_count > 0) !== has_observation))) {
        throw new DashboardApiError("invalid")
      }
      return result
    },
    async hostnameDetail(assessment: AssessmentSummary, hostname: string, query: HostnameDetailQuery, signal: AbortSignal) {
      const { provenance_page, observation_page, page_size } = query
      paged(provenance_page, page_size)
      paged(observation_page, page_size)
      if (!isCanonicalHostname(hostname)) throw new DashboardApiError("query")
      const params = new URLSearchParams({
        provenance_page: String(provenance_page), observation_page: String(observation_page), page_size: String(page_size),
      })
      const result = await get(`${assessmentPath(assessment)}/hostnames/${encodeURIComponent(hostname)}?${params}`, decodeHostnameDetail, signal)
      if (!sameContext(assessment, result) || result.hostname.hostname !== hostname ||
          !matchesPage(result.provenance, provenance_page, page_size) ||
          !matchesPage(result.observations, observation_page, page_size) ||
          result.observations.items.some((item) => item.hostname !== hostname)) {
        throw new DashboardApiError("invalid")
      }
      return result
    },
    async observations(assessment: AssessmentSummary, query: ObservationQuery, signal: AbortSignal) {
      const { hostname, scheme, outcome, http_status, status_family, tls_status, from, to, sort, direction, page, page_size } = query
      paged(page, page_size)
      if ((hostname !== undefined && !isCanonicalHostname(hostname)) ||
          (scheme !== undefined && !httpSchemes.includes(scheme)) ||
          (outcome !== undefined && !httpOutcomes.includes(outcome)) ||
          (http_status !== undefined && (!Number.isInteger(http_status) || http_status < 100 || http_status > 599)) ||
          (status_family !== undefined && !statusFamilies.includes(status_family)) ||
          (tls_status !== undefined && !tlsStatuses.includes(tls_status)) ||
          !validEvidenceTimeRange(from, to) || !observationSortKeys.includes(sort) || (direction !== "asc" && direction !== "desc")) {
        throw new DashboardApiError("query")
      }

      const params = new URLSearchParams({ page: String(page), page_size: String(page_size), sort, direction })
      for (const [key, value] of Object.entries({ hostname, scheme, outcome, http_status, status_family, tls_status, from, to })) {
        if (value !== undefined) params.set(key, String(value))
      }
      const result = await get(`${assessmentPath(assessment)}/observations?${params}`, decodeObservationPage, signal)
      if (!sameContext(assessment, result) || !matchesPage(result, page, page_size) ||
          new Set(result.items.map((item) => item.observation_id)).size !== result.items.length ||
          result.items.some((item) => (hostname && item.hostname !== hostname) || (scheme && item.scheme !== scheme) ||
            (outcome && item.outcome !== outcome) || (http_status !== undefined && item.http_status !== http_status) ||
            (status_family && (item.http_status === null || Math.floor(item.http_status / 100) !== Number(status_family[0]))) ||
            (tls_status && item.tls_status !== tls_status))) {
        throw new DashboardApiError("invalid")
      }
      return result
    },
    async audit(assessment: AssessmentSummary, query: AuditQuery, signal: AbortSignal) {
      const { kind, decision, reason, from, to, page, page_size, direction } = query
      paged(page, page_size)
      if ((kind !== undefined && !auditKinds.includes(kind)) ||
          (decision !== undefined && !auditDecisions.includes(decision)) ||
          (reason !== undefined && !auditReasons.includes(reason)) ||
          !validEvidenceTimeRange(from, to) || (direction !== "asc" && direction !== "desc")) {
        throw new DashboardApiError("query")
      }
      const params = new URLSearchParams({ page: String(page), page_size: String(page_size), sort: "occurred_at", direction })
      // The route always scopes queries to the assessment's pinned revision.
      if (assessment.revision <= 2_147_483_647) params.set("revision", String(assessment.revision))
      for (const [key, value] of Object.entries({ kind, decision, reason, from, to })) {
        if (value !== undefined) params.set(key, value)
      }
      const result = await get(`${assessmentPath(assessment)}/audit?${params}`, decodeAuditPage, signal)
      const allowed = decision === "unrecorded" ? null : decision === "allowed"
      if (!sameContext(assessment, result) || !matchesPage(result, page, page_size) ||
          new Set(result.items.map((item) => item.event_id)).size !== result.items.length ||
          result.items.some((item) => (kind && item.kind !== kind) || (reason && item.reason !== reason) ||
            (decision && item.allowed !== allowed))) {
        throw new DashboardApiError("invalid")
      }
      return result
    },
  }
}

export const dashboardClient = createDashboardClient()
