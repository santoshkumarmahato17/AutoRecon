import { dashboardClient, DashboardApiError } from "./client"
import type { AssessmentSummary } from "./contracts"

export const evidenceKinds = ["hostname", "http", "port", "directory"] as const
export type EvidenceKind = typeof evidenceKinds[number]
export type EvidenceFilters = {
  kind?: EvidenceKind
  q?: string
  status?: number
  state?: string
  source?: string
  batch?: string
  start?: string
  end?: string
  record?: string
  page?: number
  page_size?: number
}

export type IntelligenceEvidence = {
  id: number | string
  kind: EvidenceKind
  hostname: string | null
  original: string | null
  normalized: string | null
  source: string | null
  batch_id: string | null
  timestamp: string | null
  status: number | null
  state: string | null
  port: number | null
  origin: string | null
}

export type EvidencePage = {
  assessment_id: string
  revision: number
  items: IntelligenceEvidence[]
  total: number
  page: number
  page_size: number
}

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new DashboardApiError("invalid")
  return value as Record<string, unknown>
}

function integer(value: unknown, min = 0): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < min) {
    throw new DashboardApiError("invalid")
  }
  return value
}

function text(value: unknown): string | null {
  if (value === null || value === undefined) return null
  if (typeof value !== "string" || value.length > 4096) throw new DashboardApiError("invalid")
  return value
}

export function decodeRow(value: unknown): IntelligenceEvidence {
  const record = object(value)
  const kind = evidenceKinds.find((item) => item === record.kind)
  if (!kind) throw new DashboardApiError("invalid")
  return {
    id: typeof record.id === "string" ? text(record.id)! : integer(record.id),
    kind,
    hostname: text(record.hostname), original: text(record.original), normalized: text(record.normalized),
    source: text(record.source), batch_id: text(record.batch_id), timestamp: text(record.timestamp),
    status: record.status == null ? null : integer(record.status),
    port: record.port == null ? null : integer(record.port, 1),
    state: text(record.state), origin: text(record.origin),
  }
}

export async function loadIntelligenceEvidence(
  assessment: AssessmentSummary, filters: EvidenceFilters, signal: AbortSignal,
): Promise<EvidencePage> {
  const query = new URLSearchParams()
  for (const [key, value] of Object.entries(filters)) {
    if (value !== undefined && value !== "") query.set(key, String(value))
  }
  return dashboardClient.intelligenceRead(
    `/api/intelligence/${encodeURIComponent(assessment.assessment_id)}/evidence?${query}`,
    (value) => {
      const data = object(value)
      const page = integer(data.page, 1)
      const page_size = integer(data.page_size, 1)
      const total = integer(data.total)
      if (data.assessment_id !== assessment.assessment_id || data.revision !== assessment.revision
        || (filters.page !== undefined && page !== filters.page)
        || (filters.page_size !== undefined && page_size !== filters.page_size)
        || !Array.isArray(data.items) || page_size > 100
        || data.items.length !== Math.max(0, Math.min(page_size, total - (page - 1) * page_size))) {
        throw new DashboardApiError("invalid")
      }
      const items = data.items.map(decodeRow)
      if (filters.kind && items.some((row) => row.kind !== filters.kind)) {
        throw new DashboardApiError("invalid")
      }
      return { assessment_id: assessment.assessment_id, revision: assessment.revision, items, page, page_size, total }
    },
    signal,
  )
}
