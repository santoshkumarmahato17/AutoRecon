import type { AssessmentSummary } from "../services/contracts"
import { secondAssessment } from "./apiFixtures"

export function assetResponse(url: URL, assessment: AssessmentSummary, hostname: string, origin: string) {
  const items = [
    { type: "hostname", value: hostname, id: "a".repeat(64) },
    { type: "directory", value: `${origin}/Docs`, id: "b".repeat(64) },
    { type: "domain", value: "example.test", id: "c".repeat(64) },
    { type: "url", value: origin, id: "d".repeat(64) },
    { type: "port", value: `${hostname} / 443 TCP`, id: "e".repeat(64) },
  ].map((item) => ({ ...item, validation: "accepted", observation_count: 1, sources: ["review"],
    first_recorded_at: "2026-06-01T00:00:00Z", latest_recorded_at: "2026-06-01T00:00:00Z" }))
  const common = { assessment_id: assessment.assessment_id, revision: assessment.revision,
    evidence_reviewed: 1, evidence_total: 1, evidence_window: 1, evidence_window_size: 1000, truncated: false }
  const evidence = { id: "directory:1", kind: "directory", hostname, original: "/Docs", normalized: "/Docs", source: "review",
    batch_id: null, timestamp: "2026-06-01T00:00:00Z", status: 200, state: null, port: null, origin }
  const relationships = [[2, 0, "domain_hostname"], [0, 3, "host_url"], [0, 4, "host_port"], [3, 1, "url_directory"]].map(([from, to, type]) => ({
    source_id: items[Number(from)].id, destination_id: items[Number(to)].id, type,
    assessment_id: assessment.assessment_id, scope_revision: assessment.revision, evidence,
    verification: "imported_evidence", support_count: 1, sources: ["review"],
  }))
  if (url.pathname.endsWith("/assets")) {
    const type = url.searchParams.get("asset_type")
    const filtered = items.filter((item) => !type || item.type === type)
    const ids = new Set(filtered.map(({ id }) => id))
    return { ...common, items: filtered, total: filtered.length, page: 1, page_size: 40, relationships_limited: false,
      relationships: relationships.filter((edge) => ids.has(edge.source_id) && ids.has(edge.destination_id)) }
  }
  const item = items.find((item) => url.pathname.includes(item.id))
  if (url.pathname.endsWith("/history")) return {
    ...common, comparison: { ...common, assessment_id: secondAssessment.assessment_id, revision: secondAssessment.revision },
    comparison_asset: item, presence: "both", observations_changed: true, selected_only_relationships: 1,
    comparison_only_relationships: 0, selected_examples: [{ source: origin, destination: `${origin}/Docs`, relationship: relationships[3] }],
    comparison_examples: [],
  }
  const matching = relationships.filter((edge) => edge.source_id === item?.id || edge.destination_id === item?.id)
  return { ...common, asset: item, related: [], relationships: matching, relationships_total: matching.length, evidence: [], insights: [], audit: [] }
}
