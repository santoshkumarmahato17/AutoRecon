import { DashboardApiError, dashboardClient } from "./client"
import type { AssessmentSummary } from "./contracts"
import { decodeRow, evidenceKinds } from "./intelligenceEvidence"

export type DateFilters = { start: string; end: string }
export type AnalyticsFilters = DateFilters & { recentDays: number; staleDays: number }
export const comparisonCategories = { assets: "Assets", observations: "Observations", relationships: "Relationships" } as const
export type ComparisonCategory = keyof typeof comparisonCategories
export const comparisonStatuses = {
  newly_observed: "Newly observed", present_in_both: "Present in both", changed: "Changed",
  not_present_in_comparison: "Not present in comparison dataset", unable_to_determine: "Unable to determine",
} as const
export const freshnessCategories = { recent: "Recent", aging: "Aging", stale: "Stale", unknown: "Unknown age" } as const
export const analyticsPageSize = 20
export const comparisonPageSize = 20

function invalid(): never { throw new DashboardApiError("invalid") }

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return invalid()
  return value as Record<string, unknown>
}

function text(value: unknown) { return typeof value === "string" && value.length <= 8192 ? value : invalid() }
function optional(value: unknown) { return value == null ? null : text(value) }
function count(value: unknown) { return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : invalid() }
function optionalCount(value: unknown) { return value == null ? null : count(value) }
function metric(value: unknown) { return typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : invalid() }
function flag(value: unknown) { return typeof value === "boolean" ? value : invalid() }
function rate(value: unknown) { return value == null ? null : typeof value === "number" && value >= 0 && value <= 1 ? value : invalid() }
function list<T>(value: unknown, decode: (value: unknown) => T, cap: number) {
  return Array.isArray(value) && value.length <= cap ? value.map(decode) : invalid()
}
function key<T extends object>(value: unknown, choices: T) {
  return typeof value === "string" && Object.hasOwn(choices, value) ? value as keyof T : invalid()
}
function counts(value: unknown, cap = 150) {
  const entries = Object.entries(object(value))
  if (entries.length > cap) return invalid()
  return Object.fromEntries(entries.map(([name, value]) => [text(name), optionalCount(value)]))
}
function inAssessment(row: Record<string, unknown>, expected: AssessmentSummary) {
  if (row.assessment_id !== expected.assessment_id || row.revision !== expected.revision) return invalid()
}

const endpoint = (id: string, view: "analytics" | "comparison") => `/api/intelligence/${encodeURIComponent(id)}/${view}`

function paged<T>(row: Record<string, unknown>, page: number, size: number, decode: (value: unknown) => T) {
  if (row.page !== page || row.page_size !== size) return invalid()
  const total = count(row.total)
  const items = list(row.items, decode, size)
  if (items.length !== Math.max(0, Math.min(size, total - (page - 1) * size))) return invalid()
  return { items, total }
}

function freshnessRow(value: unknown) {
  const row = object(value)
  const kind = evidenceKinds.find((item) => item === row.kind) ?? invalid()
  return {
    id: text(row.id), kind, asset: optional(row.asset), hostname: optional(row.hostname),
    source: optional(row.source), batchId: optional(row.batch_id), recordedAt: optional(row.recorded_at),
    age: optionalCount(row.age_days), category: key(row.category, freshnessCategories),
  }
}

function finding(value: unknown, assessment: AssessmentSummary) {
  const row = object(value)
  if (row.assessment_id !== assessment.assessment_id) return invalid()
  return {
    id: text(row.id), rule: text(row.rule), title: text(row.title), description: text(row.description), priority: text(row.priority),
    metric: metric(row.metric), records: list(row.records, text, 100), evidence: list(row.evidence ?? [], decodeRow, 8),
    sources: list(row.sources, text, 100), action: text(row.action), generatedAt: text(row.generated_at), basis: text(row.count_basis),
  }
}

function trend(value: unknown) {
  const row = object(value)
  const date = text(row.date)
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !Number.isFinite(Date.parse(date))) return invalid()
  return {
    date, evidence: optionalCount(row.evidence), assets: optionalCount(row.assets), imports: optionalCount(row.imports),
    importedEvidence: optionalCount(row.imported_evidence), activity: optionalCount(row.activity),
    accepted: optionalCount(row.accepted), rejected: optionalCount(row.rejected), duplicates: optionalCount(row.duplicates),
    rejectionRate: rate(row.rejection_rate), duplicateRate: rate(row.duplicate_rate),
    http: counts(row.http_status), ports: counts(row.port_states), freshness: counts(row.freshness),
  }
}

function analytics(value: unknown, assessment: AssessmentSummary, filters: AnalyticsFilters, page: number) {
  const data = object(value)
  inAssessment(data, assessment)
  const scope = object(data.scope)
  if (scope.scope_id !== assessment.scope_id) return invalid()
  const distribution = object(data.distribution)
  const freshness = object(data.freshness)
  if (freshness.recent_days !== filters.recentDays || freshness.stale_days !== filters.staleDays) return invalid()
  const limits = object(data.limits)
  return {
    scope: { status: text(scope.status), approved: optional(scope.approved_at), expires: optional(scope.expires_at), domains: list(scope.domains, text, 150) },
    generatedAt: text(data.generated_at), start: optional(data.start), end: optional(data.end), counts: counts(data.counts), assessments: counts(data.assessments),
    categories: counts(distribution.categories), sources: counts(distribution.sources), validation: counts(distribution.validation),
    assessmentDistribution: counts(distribution.assessments), http: counts(data.http_status), ports: counts(data.port_states), directories: counts(data.directory_status),
    trends: list(data.trends, trend, 400), freshness: { ...paged(freshness, page, analyticsPageSize, freshnessRow), counts: counts(freshness.counts) },
    issues: list(data.issues, (row) => finding(row, assessment), 100), insights: list(data.insights, (row) => finding(row, assessment), 100),
    limits: { assets: count(limits.asset_window), assetTruncated: flag(limits.asset_truncated), quality: count(limits.quality_window),
      qualityTruncated: flag(limits.quality_truncated), assessmentDistributionTruncated: flag(limits.assessment_distribution_truncated),
      trendsTruncated: flag(limits.trends_truncated), batchHistory: flag(limits.batch_history_available) },
  }
}

function queryDates(filters: DateFilters) {
  const query = new URLSearchParams()
  if (filters.start) query.set("start", filters.start)
  if (filters.end) query.set("end", filters.end)
  return query
}

export function loadAnalytics(assessment: AssessmentSummary, filters: AnalyticsFilters, page: number, signal: AbortSignal) {
  const query = queryDates(filters)
  query.set("recent_days", String(filters.recentDays)); query.set("stale_days", String(filters.staleDays))
  query.set("page", String(page)); query.set("page_size", String(analyticsPageSize))
  return dashboardClient.intelligenceRead(`${endpoint(assessment.assessment_id, "analytics")}?${query}`,
    (value) => analytics(value, assessment, filters, page), signal)
}

function side(value: unknown, assessment: AssessmentSummary) {
  const row = object(value)
  inAssessment(row, assessment)
  if (row.scope_id !== assessment.scope_id) return invalid()
  return {
    evidenceReviewed: count(row.evidence_reviewed), evidenceTotal: count(row.evidence_total), truncated: flag(row.truncated),
    counts: counts(row.counts), quality: counts(row.quality), batchProvenance: flag(row.batch_provenance_available),
    sources: list(row.sources, (value) => { const item = object(value); return { source: text(item.source), count: count(item.count) } }, 150),
    sourcesLimited: flag(row.sources_limited),
    recentBatches: list(row.recent_batches, (value) => {
      const item = object(value)
      return { id: text(item.batch_id), kind: text(item.evidence_kind), date: text(item.imported_at) }
    }, 8),
    first: optional(row.first_recorded_at), latest: optional(row.latest_recorded_at),
  }
}

function comparisonItem(value: unknown) {
  const row = object(value)
  return {
    id: text(row.id), kind: text(row.kind), label: text(row.label), status: key(row.status, comparisonStatuses),
    baseline: row.baseline == null ? null : decodeRow(row.baseline), comparison: row.comparison == null ? null : decodeRow(row.comparison),
  }
}

const compatibility = { same_revision: true, equivalent_rules: true, different_rules: true, unavailable: true }

export function loadHistoricalComparison(assessment: AssessmentSummary, other: AssessmentSummary, filters: DateFilters,
  category: ComparisonCategory, page: number, signal: AbortSignal) {
  const query = queryDates(filters)
  query.set("comparison", other.assessment_id); query.set("category", category)
  query.set("page", String(page)); query.set("page_size", String(comparisonPageSize))
  return dashboardClient.intelligenceRead(`${endpoint(assessment.assessment_id, "comparison")}?${query}`, (value) => {
    const row = object(value)
    if (row.category !== category) return invalid()
    return {
      ...paged(row, page, comparisonPageSize, comparisonItem), baseline: side(row.baseline, assessment), comparison: side(row.comparison, other),
      compatibility: key(row.compatibility, compatibility), statuses: counts(row.statuses),
    }
  }, signal)
}

export type AnalyticsReport = Awaited<ReturnType<typeof loadAnalytics>>
export type HistoricalComparisonReport = Awaited<ReturnType<typeof loadHistoricalComparison>>
