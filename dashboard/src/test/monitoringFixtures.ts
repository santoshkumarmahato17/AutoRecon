import { firstAssessment } from "./apiFixtures"

export function monitoringPage(url: URL, unavailable = false) {
  const timeline = url.searchParams.get("view") === "timeline"
  const records = Array.from({ length: 18 }, (_, index) => ({
    id: `event:${index}`, rule_id: "rejection_rate", reference: String(index + 1),
    title: index === 0 ? "Import rejection threshold reached" : `Retained event ${index}`,
    description: "The recorded batch exceeded its threshold.", action: "Review batch decisions.",
    category: index === 0 ? "evidence" : "assessment",
    severity: index === 0 ? "warning" : "info",
    status: "new", source: "batch", event_type: timeline ? "operational" : "notification",
    timestamp: new Date(Date.UTC(2026, 10, 30 - index)).toISOString(), timestamp_kind: "recorded",
    assessment_id: firstAssessment.assessment_id, revision: firstAssessment.revision,
    batch_id: "abc10000-0000-4000-8000-000000000001",
  }))
  const severity = url.searchParams.get("severity")
  const category = url.searchParams.get("category")
  const search = url.searchParams.get("q")
  const rows = unavailable ? [] : records.filter((event) =>
    (!severity || event.severity === severity) && (!category || event.category === category)
      && (!search || event.title.toLowerCase().includes(search.toLowerCase())))
  if (url.searchParams.get("order") === "oldest") rows.reverse()
  const page = Number(url.searchParams.get("page"))
  const size = Number(url.searchParams.get("page_size"))
  return {
    items: rows.slice((page - 1) * size, page * size), page, page_size: size, total: rows.length,
    counts: { total: rows.length, new: timeline ? 0 : rows.length,
      warning: rows.filter((item) => item.severity === "warning").length, error: 0, critical: 0 },
    checked_at: "2026-12-01T15:05:00Z", limited: false, invalid_records: 0,
    refresh_seconds: 15, database_status: unavailable ? "incompatible" : "ready",
  }
}
