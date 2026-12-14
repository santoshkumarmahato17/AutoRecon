import { DashboardApiError, dashboardClient } from "./client"
import type { AssessmentSummary } from "./contracts"
import { decodeRow } from "./intelligenceEvidence"
import type { IntelligenceEvidence } from "./intelligenceEvidence"

export const assetTypes = { domain: "Domain", hostname: "Hostname", ip: "IP address", url: "URL", port: "Port", directory: "Directory" } as const
export const relationshipTypes = { domain_hostname: "Approved domain to hostname", host_url: "Host to URL", host_port: "Host to reported port", url_http: "URL to HTTP observation", url_directory: "URL to directory" } as const
export type AssetType = keyof typeof assetTypes
type Asset = ReturnType<typeof asset>
type Relationship = ReturnType<typeof relationship>

function invalid(): never { throw new DashboardApiError("invalid") }
function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return invalid()
  return value as Record<string, unknown>
}
function string(value: unknown) { return typeof value === "string" && value.length <= 8192 ? value : invalid() }
function optional(value: unknown) { return value === null ? null : string(value) }
function count(value: unknown) { return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : invalid() }
function flag(value: unknown) { return typeof value === "boolean" ? value : invalid() }
function list<T>(value: unknown, decode: (value: unknown) => T, cap: number) {
  return Array.isArray(value) && value.length <= cap ? value.map(decode) : invalid()
}
function key<T extends object>(value: unknown, choices: T) {
  return typeof value === "string" && Object.hasOwn(choices, value) ? value as keyof T : invalid()
}
function id(value: unknown) { const text = string(value); return /^[0-9a-f]{64}$/.test(text) ? text : invalid() }

function asset(value: unknown) {
  const row = object(value)
  return {
    id: id(row.id), type: key(row.type, assetTypes), value: string(row.value), validation: string(row.validation),
    first: optional(row.first_recorded_at), latest: optional(row.latest_recorded_at), observations: count(row.observation_count),
    sources: list(row.sources, string, 30),
  }
}
function relationship(value: unknown, assessment: AssessmentSummary) {
  const row = object(value)
  if (row.assessment_id !== assessment.assessment_id || row.scope_revision !== assessment.revision) return invalid()
  const type = key(row.type, relationshipTypes)
  return {
    from: id(row.source_id), to: type === "url_http" ? string(row.destination_id) : id(row.destination_id),
    type, verification: string(row.verification), evidence: decodeRow(row.evidence),
    count: count(row.support_count), sources: list(row.sources, string, 30),
  }
}

function scope(data: Record<string, unknown>, assessment: AssessmentSummary) {
  if (data.assessment_id !== assessment.assessment_id || data.revision !== assessment.revision) return invalid()
  return { truncated: flag(data.truncated), reviewed: count(data.evidence_reviewed), evidenceTotal: count(data.evidence_total),
    window: count(data.evidence_window), windowSize: count(data.evidence_window_size) }
}

export type AssetFilters = Record<string, string>
export type AssetPage = ReturnType<typeof page>
export type { Asset, Relationship }

function page(value: unknown, assessment: AssessmentSummary, requested: number, size: number) {
  const data = object(value)
  if (data.page !== requested || data.page_size !== size) return invalid()
  const items = list(data.items, asset, size)
  const total = count(data.total)
  if (items.length !== Math.max(0, Math.min(size, total - (requested - 1) * size))) return invalid()
  return { ...scope(data, assessment), items, total, limited: flag(data.relationships_limited),
    relationships: list(data.relationships, (row) => relationship(row, assessment), 100) }
}

const path = (assessment: AssessmentSummary) => `/api/intelligence/${assessment.assessment_id}/assets`

export function loadAssets(assessment: AssessmentSummary, filters: AssetFilters, requested: number, signal: AbortSignal) {
  const size = 40
  const query = new URLSearchParams({ ...filters, page: String(requested), page_size: String(size) })
  return dashboardClient.intelligenceRead(`${path(assessment)}?${query}`, (value) => page(value, assessment, requested, size), signal)
}

export function loadAsset(assessment: AssessmentSummary, identifier: string, filters: AssetFilters, signal: AbortSignal) {
  return dashboardClient.intelligenceRead(`${path(assessment)}/${identifier}?${new URLSearchParams(filters)}`, (value) => {
    const data = object(value)
    const selected = asset(data.asset)
    if (selected.id !== identifier) return invalid()
    return {
      ...scope(data, assessment), asset: selected, related: list(data.related, asset, 30), evidence: list(data.evidence, decodeRow, 30),
      relationships: list(data.relationships, (row) => relationship(row, assessment), 30),
      relationshipTotal: count(data.relationships_total),
      insights: list(data.insights, (row) => { const item = object(row); return { code: string(item.code), count: count(item.count), evidence: optional(item.evidence_id) } }, 30),
      audit: list(data.audit, (row) => { const item = object(row); return { id: string(item.id), timestamp: string(item.timestamp), reason: string(item.reason), batch: optional(item.batch_id) } }, 30),
    }
  }, signal)
}

export function loadAssetHistory(assessment: AssessmentSummary, identifier: string, comparison: AssessmentSummary, filters: AssetFilters, signal: AbortSignal) {
  const query = new URLSearchParams({ ...filters, comparison: comparison.assessment_id })
  return dashboardClient.intelligenceRead(`${path(assessment)}/${identifier}/history?${query}`, (value) => {
    const data = object(value)
    const left = scope(data, assessment)
    const right = scope(object(data.comparison), comparison)
    const other = data.comparison_asset ? asset(data.comparison_asset) : null
    if (other && other.id !== identifier) return invalid()
    const example = (value: unknown, owner: AssessmentSummary) => {
      const entry = object(value)
      return { source: string(entry.source), destination: string(entry.destination), relationship: relationship(entry.relationship, owner) }
    }
    return {
      truncated: left.truncated || right.truncated, comparison: other, window: left.window,
      presence: key(data.presence, { both: true, selected_only: true, comparison_only: true }),
      changed: data.observations_changed === null ? null : flag(data.observations_changed),
      selectedOnly: count(data.selected_only_relationships), comparisonOnly: count(data.comparison_only_relationships),
      selectedExamples: list(data.selected_examples, (entry) => example(entry, assessment), 30),
      comparisonExamples: list(data.comparison_examples, (entry) => example(entry, comparison), 30),
    }
  }, signal)
}

export function evidenceLocation(assessment: AssessmentSummary, row: IntelligenceEvidence) {
  const query = new URLSearchParams({ overviewAssessment: assessment.assessment_id, intelKind: row.kind, intelRecord: String(row.id) })
  if (row.hostname) query.set("intelHost", row.hostname)
  if (row.source) query.set("intelSource", row.source)
  if (row.batch_id) query.set("intelBatch", row.batch_id)
  return `/evidence?${query}`
}
