import { dashboardClient } from "./client"
import { isAssessmentId, isTimestamp } from "./contracts"
import type { AssessmentSummary } from "./contracts"

export const severities = ["info", "success", "warning", "error", "critical"] as const
export const statuses = ["new", "reviewed", "resolved", "expired"] as const
export const categories = ["assessment", "evidence", "database", "reporting", "system"] as const
export const sources = ["audit", "batch", "approval", "cli", "report", "readiness"] as const
const eventTypes = ["audit", "operational", "notification"] as const
const databaseStatuses = ["ready", "not_configured", "unavailable", "incompatible"] as const
const countKeys = ["total", "new", "warning", "error", "critical"] as const

function invalid(): never { throw new TypeError("Invalid monitoring response") }
function object(value: unknown): Record<string, unknown> {
  if (!value || Array.isArray(value) || typeof value !== "object") return invalid()
  return value as Record<string, unknown>
}
function choice<T extends string>(value: unknown, options: readonly T[]): T {
  return options.find((option) => option === value) ?? invalid()
}
function text(value: unknown, max: number): string {
  return typeof value === "string" && value.length > 0 && value.length <= max ? value : invalid()
}
function integer(value: unknown, min: number, max: number): number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= min && value <= max ? value : invalid()
}
function uuid(value: unknown) {
  const id = text(value, 36)
  return isAssessmentId(id) ? id : invalid()
}
function stamp(value: unknown) {
  const date = text(value, 40)
  return isTimestamp(date) ? date : invalid()
}
function decodeEvent(value: unknown) {
  const event = object(value)
  return {
    id: text(event.id, 240), title: text(event.title, 120), description: text(event.description, 300),
    action: text(event.action, 200), category: choice(event.category, categories),
    severity: choice(event.severity, severities), status: choice(event.status, statuses),
    source: choice(event.source, sources.slice(0, 4)), eventType: choice(event.event_type, eventTypes),
    reference: text(event.reference, 72), ruleId: text(event.rule_id, 50),
    timestamp: stamp(event.timestamp), timestampKind: choice(event.timestamp_kind, ["recorded", "deadline"] as const),
    assessmentId: event.assessment_id === null ? null : uuid(event.assessment_id),
    revision: event.revision === null ? null : integer(event.revision, 1, Number.MAX_SAFE_INTEGER),
    batchId: event.batch_id === null ? null : uuid(event.batch_id),
    attemptId: event.attempt_id == null ? null : uuid(event.attempt_id),
    outcome: event.outcome == null ? null : choice(event.outcome, ["started", "succeeded", "failed", "rolled_back", "replayed", "warning"] as const),
  }
}
export type MonitoringEvent = ReturnType<typeof decodeEvent>

export function loadMonitoring(parameters: URLSearchParams, signal: AbortSignal) {
  return dashboardClient.monitoring(parameters, (value) => {
    const page = object(value)
    const total = integer(page.total, 0, 10_000)
    const number = integer(page.page, 1, 10_000)
    const size = integer(page.page_size, 1, 100)
    if (String(number) !== parameters.get("page") || String(size) !== parameters.get("page_size") ||
      typeof page.limited !== "boolean" || !Array.isArray(page.items) ||
      page.items.length !== Math.max(0, Math.min(size, total - (number - 1) * size))) return invalid()
    const items = page.items.map(decodeEvent)
    const selected = parameters.get("assessment")
    if (selected && items.some((event) => event.assessmentId !== selected)) return invalid()
    const rawCounts = object(page.counts)
    const counts = countKeys.map((key) => ({ key, count: integer(rawCounts[key], 0, total) }))
    if (counts[0].count !== total) return invalid()
    return {
      items, total, counts, limited: page.limited, invalidRecords: integer(page.invalid_records, 0, 1500),
      checkedAt: stamp(page.checked_at), refreshSeconds: integer(page.refresh_seconds, 15, 300),
      databaseStatus: choice(page.database_status, databaseStatuses),
      journalStatus: page.journal_status === undefined ? "disabled" :
        choice(page.journal_status, ["disabled", "ready", "unavailable"] as const),
    }
  }, signal)
}

const reportOutcomes = {
  verification_failed: { title: "Report verification failed", severity: "error",
    description: "The selected artifact or manifest could not be verified." },
  integrity_mismatch: { title: "Report integrity mismatch", severity: "error",
    description: "The artifact did not match the expected digest." },
  generation_failed: { title: "Report generation failed", severity: "error",
    description: "The dashboard could not generate the requested export." },
} as const
type ReportOutcome = keyof typeof reportOutcomes
const reportOutcomeKey = "autorecon:report-outcomes"
type LocalReportOutcome = {
  id: string; code: ReportOutcome; assessmentId: string; revision: number; timestamp: string;
}

function readReportOutcomes(): LocalReportOutcome[] {
  try {
    const raw: unknown = JSON.parse(sessionStorage.getItem(reportOutcomeKey) ?? "[]")
    if (!Array.isArray(raw)) return []
    return raw.slice(0, 24).flatMap((value: unknown) => {
      try {
        const item = object(value)
        return [{ id: uuid(item.id), code: choice(item.code, Object.keys(reportOutcomes) as ReportOutcome[]),
          assessmentId: uuid(item.assessmentId), timestamp: stamp(item.timestamp),
          revision: integer(item.revision, 1, Number.MAX_SAFE_INTEGER) }]
      } catch { return [] }
    })
  } catch { return [] }
}

export function recordReportOutcome(assessment: AssessmentSummary, code: ReportOutcome) {
  try {
    const entry = { id: crypto.randomUUID(), code, assessmentId: assessment.assessment_id,
      revision: assessment.revision, timestamp: new Date().toISOString() }
    const prior = readReportOutcomes()
    // A double click or retry can be an independent action; coalesce identical recent failures.
    if (prior.some((item) => item.code === code && item.assessmentId === entry.assessmentId &&
      item.revision === entry.revision && Date.parse(entry.timestamp) - Date.parse(item.timestamp) < 1000)) return
    sessionStorage.setItem(reportOutcomeKey, JSON.stringify([entry, ...prior].slice(0, 24)))
  } catch { /* Storage can be unavailable in a browser session. */ }
}

export function reportOutcomeEvents() {
  return readReportOutcomes().map((event) => ({ ...event, ...reportOutcomes[event.code] }))
}
