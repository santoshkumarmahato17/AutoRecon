import { firstAssessment, secondAssessment } from "./apiFixtures"

const stamp = "2026-06-01T13:00:00Z"
const host = "portal.example.test"
const batch = "aaaaaaaa-0000-4000-8000-000000000001"
const scope = { scope_id: firstAssessment.scope_id, status: "active", approved_at: stamp, expires_at: "2026-08-01T00:00:00Z", domains: ["example.test"] }

function paging(url: URL) {
  const page = Number(url.searchParams.get("page") ?? 1)
  const page_size = Number(url.searchParams.get("page_size") ?? 20)
  return { page, page_size, offset: (page - 1) * page_size }
}

export function analyticsFixture(url: URL, assessment = firstAssessment) {
  const { page, page_size, offset } = paging(url)
  const rows = Array.from({ length: 21 }, (_, index) => ({
    id: `http:${index + 1}`, kind: "http", asset: host, hostname: host, source: "fixture",
    batch_id: null, recorded_at: index === 0 ? null : stamp, age_days: index === 0 ? null : 42, category: index === 0 ? "unknown" : "aging",
  }))
  const issue = {
    id: `${assessment.assessment_id}:unknown_timestamp`, rule: "unknown_timestamp", title: "Unreliable timestamp", description: "An observation lacks a usable timestamp.",
    priority: "review", metric: 1, assessment_id: assessment.assessment_id,
    records: [`hostname:${"a".repeat(64)}`, `batch:${batch}`], sources: ["fixture"],
    evidence: [{ id: `hostname:${"a".repeat(64)}`, kind: "hostname", hostname: host, source: "fixture", batch_id: batch }],
    action: "Review source timestamps.", generated_at: stamp, count_basis: "window",
  }
  const trend = {
    date: "2026-06-01", evidence: 1, assets: 1, imports: 1, imported_evidence: 3, activity: 1,
    accepted: 1, rejected: 1, duplicates: 1, rejection_rate: 0.25, duplicate_rate: 0.25,
    http_status: { "2xx": 1 }, port_states: { open: 1 }, freshness: { aging: 1 },
  }
  return {
    assessment_id: assessment.assessment_id, revision: assessment.revision, scope, generated_at: stamp,
    start: url.searchParams.get("start"), end: url.searchParams.get("end"), counts: { assets: 2, hostnames: 1, http: 21, ports: 0, directories: 0, batches: 1, accepted: 1, rejected: 1, invalid: 1 },
    assessments: { total: 2, active: 2, completed: 0, archived: 0 },
    distribution: { categories: { hostname: 1, http: 21 }, sources: { fixture: 22 }, validation: { accepted: 1, rejected: 1, duplicates: 1 }, assessments: { [assessment.assessment_id]: 22 } },
    http_status: { "2xx": 21 }, port_states: { open: 0, unknown: 0 }, directory_status: { "2xx": 0 },
    trends: [trend, { ...trend, date: "2026-06-03", http_status: {} }],
    freshness: {
      recent_days: Number(url.searchParams.get("recent_days") ?? 30), stale_days: Number(url.searchParams.get("stale_days") ?? 90),
      page, page_size, total: rows.length, items: rows.slice(offset, offset + page_size), counts: { recent: 0, aging: 20, stale: 0, unknown: 1 },
    },
    issues: [issue],
    insights: [{ ...issue, id: "rate", rule: "high_rejection_rate", title: "High recorded rejection rate", metric: 0.25, count_basis: "exact" }],
    limits: { asset_window: 1000, asset_truncated: false, quality_window: 1000, quality_truncated: false,
      assessment_distribution_truncated: false, trends_truncated: false, batch_history_available: true },
  }
}

export function comparisonFixture(url: URL) {
  const { page, page_size, offset } = paging(url)
  const category = url.searchParams.get("category") ?? "observations"
  const side = (assessment: typeof firstAssessment) => ({
    assessment_id: assessment.assessment_id, scope_id: assessment.scope_id, revision: assessment.revision,
    evidence_reviewed: 1, evidence_total: 1, truncated: false, counts: { assets: 1, http: 1, batches: 1 },
    quality: { accepted: 1, rejected: 0 }, sources: [{ source: "fixture", count: 1 }], sources_limited: false,
    batch_provenance_available: true, recent_batches: [{ batch_id: batch, evidence_kind: "http", imported_at: stamp }],
    first_recorded_at: stamp, latest_recorded_at: stamp,
  })
  const row = {
    id: "http:1", kind: "http", hostname: host, original: null, normalized: host, source: "fixture",
    batch_id: batch, timestamp: stamp, status: 200, state: "reachable", port: 443, origin: `https://${host}`,
  }
  const rows = [{ id: "diff:1", kind: "http", label: host, status: "changed", baseline: row, comparison: { ...row, id: "http:2", status: 403 } }]
  return {
    baseline: side(firstAssessment), comparison: side(secondAssessment), compatibility: "different_rules", category,
    page, page_size, total: rows.length, items: rows.slice(offset, offset + page_size),
    statuses: { newly_observed: 0, present_in_both: 0, changed: 1, not_present_in_comparison: 0, unable_to_determine: 0 },
  }
}
