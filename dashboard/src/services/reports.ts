import { DashboardApiError, dashboardClient } from "./client"
import type { AssessmentSummary } from "./contracts"

export const reportTypes = {
  executive: "Executive summary", technical: "Technical assessment", inventory: "Evidence inventory",
  comparison: "Historical comparison", quality: "Data quality",
} as const
export const reportSections = {
  overview: "Assessment overview", scope: "Approved scope", evidence: "Evidence inventory", assets: "Asset inventory",
  relationships: "Asset relationships", provenance: "Import provenance", audit: "Audit references", analytics: "Analytics",
  trends: "Trends", quality: "Data quality", insights: "Evidence intelligence", comparison: "Historical comparison",
} as const
export const reportFormats = { json: "JSON", csv: "CSV", html: "HTML", pdf: "PDF" } as const
export type ReportType = keyof typeof reportTypes
export type ReportSection = keyof typeof reportSections
export type ReportFormat = keyof typeof reportFormats
export type ReportOptions = {
  type: ReportType; start: string; end: string; sections: ReportSection[]; charts: boolean;
  details: boolean; comparison: string; page: number;
}

const pageSize = 25
const maxArtifactBytes = 4 * 1024 * 1024
const hashPattern = /^[a-f0-9]{64}$/
const mimeType: Record<ReportFormat, string> = { json: "application/json", csv: "text/csv", html: "text/html", pdf: "application/pdf" }
type Data = Record<string, unknown>

function invalid(): never { throw new DashboardApiError("invalid") }
function object(value: unknown): Data {
  if (!value || typeof value !== "object" || Array.isArray(value)) return invalid()
  return value as Data
}
function text(value: unknown, limit = 8192) { return typeof value === "string" && value.length <= limit ? value : invalid() }
function count(value: unknown) { return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : invalid() }
function strings(value: unknown, limit: number) {
  return Array.isArray(value) && value.length <= limit ? value.map((item) => text(item)) : invalid()
}
function matchesBinding(value: Data, assessment: AssessmentSummary) {
  if (value.assessment_id !== assessment.assessment_id || value.scope_revision !== assessment.revision) return invalid()
}

function decodeMetadata(value: unknown, assessment: AssessmentSummary, options: ReportOptions) {
  const raw = object(value)
  matchesBinding(raw, assessment)
  if (raw.scope_id !== assessment.scope_id || raw.report_type !== options.type ||
    raw.comparison_assessment_id !== (options.comparison || null) || !hashPattern.test(text(raw.snapshot_sha256, 64))) return invalid()
  return { raw, id: text(raw.report_id, 128), hash: text(raw.snapshot_sha256, 64), generatedAt: text(raw.generated_at, 80),
    version: count(raw.report_schema_version), softwareVersion: text(raw.software_version, 64), assessmentId: assessment.assessment_id,
    scopeRevision: assessment.revision, type: options.type }
}

function reportPath(assessment: AssessmentSummary, options: ReportOptions) {
  const query = new URLSearchParams({ report_type: options.type, sections: options.sections.join(","), charts: String(options.charts),
    evidence_details: String(options.details), page: String(options.page), page_size: String(pageSize) })
  if (options.start) query.set("start", options.start)
  if (options.end) query.set("end", options.end)
  if (options.comparison) query.set("comparison", options.comparison)
  return { query, path: `/api/intelligence/${encodeURIComponent(assessment.assessment_id)}/report` }
}

export function loadReportPreview(assessment: AssessmentSummary, options: ReportOptions, signal: AbortSignal) {
  const { path, query } = reportPath(assessment, options)
  return dashboardClient.intelligenceRead(`${path}?${query}`, (value) => {
    const data = object(value)
    const metadata = decodeMetadata(data.metadata, assessment, options)
    const snapshot = object(data.snapshot)
    const binding = object(snapshot.assessment)
    matchesBinding(binding, assessment)
    if (binding.scope_id !== assessment.scope_id) return invalid()
    const report = object(snapshot.report)
    if (report.report_type !== options.type || report.page !== options.page || report.page_size !== pageSize ||
      report.comparison !== (options.comparison || null) || report.charts !== options.charts || report.evidence_details !== options.details) return invalid()
    const selected = strings(report.sections, Object.keys(reportSections).length)
    if (selected.length !== options.sections.length || new Set(selected).size !== selected.length ||
      selected.some((key) => !options.sections.includes(key as ReportSection))) return invalid()
    const sections = object(snapshot.sections)
    const executiveSummary = object(snapshot.executive_summary)
    const counts = Object.entries(object(executiveSummary.evidence_counts)).map(([label, value]) => [label, count(value)] as const)
    return { metadata, title: text(report.title), state: text(binding.state), scopeId: assessment.scope_id,
      comparisonScopeId: report.comparison_scope_id == null ? null : text(report.comparison_scope_id, 36),
      comparisonRevision: report.comparison_scope_revision == null ? null : count(report.comparison_scope_revision),
      start: report.start == null ? null : text(report.start), end: report.end == null ? null : text(report.end), counts,
      options, size: pageSize, total: count(report.inventory_total), limitations: strings(report.limitations, 64),
      sources: strings(report.data_sources, 256), sections: selected.map((key) => {
        const rows = sections[key]
        if (!Array.isArray(rows) || rows.length > 100) return invalid()
        return { title: reportSections[key as ReportSection], key, rows: rows.map(object) }
      }),
    }
  }, signal)
}

export function loadReportArtifact(assessment: AssessmentSummary, options: ReportOptions, format: ReportFormat,
  expectedSnapshot: string, signal: AbortSignal) {
  const { path, query } = reportPath(assessment, options)
  query.set("format", format)
  query.set("expected_snapshot", expectedSnapshot)
  return dashboardClient.intelligenceRead(`${path}?${query}`, (value) => {
    const data = object(value)
    const metadata = decodeMetadata(data.metadata, assessment, options)
    if (metadata.hash !== expectedSnapshot) return invalid()
    const filename = text(data.filename, 128)
    const contentType = text(data.content_type, 128)
    if (!/^[\w.-]+$/.test(filename) || !filename.endsWith(`.${format}`) || !filename.startsWith("report") ||
      contentType.split(";", 1)[0] !== mimeType[format]) return invalid()
    const hashes = object(data.artifact_sha256)
    const hash = text(hashes[filename], 64)
    if (Object.keys(hashes).length !== 1 || !hashPattern.test(hash)) return invalid()
    const base64 = text(data.content_base64, Math.ceil(maxArtifactBytes / 3) * 4)
    let bytes: string
    try { bytes = atob(base64) } catch { return invalid() }
    return { metadata, filename, format, hash, blob: new Blob([Uint8Array.from(bytes, (byte) => byte.charCodeAt(0))], { type: contentType }),
      manifest: new Blob([JSON.stringify({ metadata: metadata.raw, artifact_sha256: hashes }, null, 2)], { type: "application/json" }) }
  }, signal)
}

export type ReportPreview = Awaited<ReturnType<typeof loadReportPreview>>
export type ReportArtifact = Awaited<ReturnType<typeof loadReportArtifact>>
export type ReportHistoryEntry = {
  id: string; assessmentId: string; scopeRevision: number; generatedAt: string; type: ReportType;
  filename: string; format: ReportFormat; hash: string; snapshot: string;
}

const historyKey = "autorecon:report-history"
export function reportHistory(): ReportHistoryEntry[] {
  try {
    const saved: unknown = JSON.parse(sessionStorage.getItem(historyKey) ?? "[]")
    if (!Array.isArray(saved)) return []
    return saved.slice(0, 12).map((value) => {
      const entry = object(value)
      const format = text(entry.format) as ReportFormat
      const type = text(entry.type) as ReportType
      if (!Object.hasOwn(reportFormats, format) || !Object.hasOwn(reportTypes, type) ||
        !hashPattern.test(text(entry.hash, 64)) || !hashPattern.test(text(entry.snapshot, 64))) return invalid()
      return { format, type, id: text(entry.id, 128), assessmentId: text(entry.assessmentId, 36), scopeRevision: count(entry.scopeRevision),
        generatedAt: text(entry.generatedAt, 80), filename: text(entry.filename, 128), hash: text(entry.hash), snapshot: text(entry.snapshot) }
    })
  } catch { return [] }
}

export function addReportHistory(artifact: ReportArtifact, current: ReportHistoryEntry[]) {
  const { metadata, filename, format, hash } = artifact
  const entry: ReportHistoryEntry = { id: metadata.id, assessmentId: metadata.assessmentId, scopeRevision: metadata.scopeRevision,
    generatedAt: metadata.generatedAt, type: metadata.type, filename, format, hash, snapshot: metadata.hash }
  const newest = [entry, ...current.filter((item) => item.id !== entry.id || item.format !== entry.format)].slice(0, 12)
  try { sessionStorage.setItem(historyKey, JSON.stringify(newest)) } catch { /* This view still retains history in memory. */ }
  return newest
}

export function downloadReportFile(blob: Blob, filename: string) {
  const href = URL.createObjectURL(blob)
  const link = document.createElement("a")
  link.href = href
  link.download = filename
  link.click()
  window.setTimeout(() => URL.revokeObjectURL(href), 0)
}

export async function verifyReportFile(file: Blob, expectedHash: string) {
  if (file.size > maxArtifactBytes) throw new Error("The file exceeds the verification limit.")
  const digest = await crypto.subtle.digest("SHA-256", await file.arrayBuffer())
  const hex = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("")
  return hex === expectedHash
}

export async function reportManifestDigest(file: Blob, assessment: AssessmentSummary) {
  if (file.size > 64 * 1024) return invalid()
  const manifest = object(JSON.parse(await file.text()))
  const metadata = object(manifest.metadata)
  matchesBinding(metadata, assessment)
  const hashes = Object.entries(object(manifest.artifact_sha256))
  if (hashes.length !== 1 || !hashPattern.test(text(metadata.snapshot_sha256, 64))) return invalid()
  const [name, hash] = hashes[0]
  if (!/^report\.(json|csv|html|pdf)$/.test(name) || !hashPattern.test(text(hash, 64))) return invalid()
  return text(hash, 64)
}
