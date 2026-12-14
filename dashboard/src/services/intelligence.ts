import { DashboardApiError, dashboardClient } from "./client"
import type { AssessmentSummary } from "./contracts"

export const intelligenceCounts = ["hostnames", "http", "ports", "directories", "batches", "accepted", "rejected", "duplicates", "invalid"] as const
export const assessmentCounts = ["total", "active", "completed", "cancelled", "archived", "unknown"] as const
export const healthCounts = ["assessments", "hostnames", "http", "ports", "directories", "batches"] as const

export type Count = number | null
type Counts<K extends string = string> = Record<K, Count>
export type TimelineEvent = { id: string; timestamp: string; category: string; outcome: string | null; reason: string | null; batch_id: string | null }
export type Intelligence = {
  assessment_id: string; revision: number; state: string | null
  counts: Counts<typeof intelligenceCounts[number]>
  assessments: Counts<typeof assessmentCounts[number]>
  http_status: Counts; port_states: Counts; directory_status: Counts
  activity: { date: string; imports: Count; evidence: Count }[]
  activity_limited: boolean
  timeline: TimelineEvent[]
  timeline_limited: boolean
  approved_domains: { name: string; include_subdomains: boolean }[]
  latest_activity: string | null; created_at: string | null
}
export type SystemHealth = {
  status: string; schema_version: Count; size_bytes: Count; api_version: string
  counts: Counts<typeof healthCounts[number]>; integrity: string | null
}

function invalid(): never {
  throw new DashboardApiError("invalid")
}

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return invalid()
  return value as Record<string, unknown>
}

function text(value: unknown, max = 300): string {
  return typeof value === "string" && value.length <= max ? value : invalid()
}

function optionalText(value: unknown): string | null {
  return value === null ? null : text(value)
}

function count(value: unknown): Count {
  return value === null || (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) ? value as Count : invalid()
}

function counts<K extends string>(value: unknown, keys?: readonly K[]): Counts<K> {
  const source = record(value)
  const names = keys ?? Object.keys(source)
  if (names.length > 24) return invalid()
  return Object.fromEntries(names.map((key) => [text(key, 48), count(source[key])])) as Counts<K>
}

function rows<T>(value: unknown, max: number, read: (row: Record<string, unknown>) => T): T[] {
  if (!Array.isArray(value) || value.length > max) return invalid()
  return value.map((item) => read(record(item)))
}

function decodeIntelligence(value: unknown): Intelligence {
  const row = record(value)
  const revision = count(row.revision)
  if (!revision) return invalid()
  return {
    assessment_id: text(row.assessment_id, 36), revision, state: optionalText(row.state),
    counts: counts(row.counts, intelligenceCounts), assessments: counts(row.assessments, assessmentCounts),
    http_status: counts(row.http_status), port_states: counts(row.port_states), directory_status: counts(row.directory_status),
    activity: rows(row.activity, 370, (item) => ({ date: text(item.date, 10), imports: count(item.imports), evidence: count(item.evidence) })),
    activity_limited: row.activity_limited === true,
    timeline: rows(row.timeline, 100, (item) => ({
      id: typeof item.id === "number" ? String(count(item.id)) : text(item.id),
      timestamp: text(item.timestamp), category: text(item.category),
      outcome: optionalText(item.outcome), reason: optionalText(item.reason), batch_id: optionalText(item.batch_id),
    })),
    timeline_limited: row.timeline_limited === true,
    approved_domains: rows(row.approved_domains, 400, (item) => ({
      name: text(item.name, 254),
      include_subdomains: typeof item.include_subdomains === "boolean" ? item.include_subdomains : invalid(),
    })),
    latest_activity: optionalText(row.latest_activity), created_at: optionalText(row.created_at),
  }
}

export async function loadIntelligence(assessment: AssessmentSummary, signal: AbortSignal): Promise<Intelligence> {
  const result = await dashboardClient.intelligenceRead(`/api/intelligence/${assessment.assessment_id}`, decodeIntelligence, signal)
  if (result.assessment_id !== assessment.assessment_id || result.revision !== assessment.revision) return invalid()
  return result
}

export function loadSystemHealth(signal: AbortSignal) {
  return dashboardClient.intelligenceRead("/api/system/health", (value): SystemHealth => {
    const row = record(value)
    return {
      status: text(row.status), schema_version: count(row.schema_version), size_bytes: count(row.size_bytes),
      api_version: text(row.api_version), counts: counts(row.counts, healthCounts), integrity: optionalText(row.integrity),
    }
  }, signal)
}
