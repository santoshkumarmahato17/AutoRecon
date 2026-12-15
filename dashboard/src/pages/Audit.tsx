import { ListChecks } from "lucide-react"
import { useCallback, useState } from "react"
import { useLocation } from "react-router-dom"
import { CsvExport } from "../components/CsvExport"
import { DataTable } from "../components/DataTable"
import type { Column } from "../components/DataTable"
import { DateRangeFilter, emptyDateRange, utcDateBounds } from "../components/DateRangeFilter"
import { DetailDrawer, DetailFields } from "../components/DetailDrawer"
import { EmptyState } from "../components/EmptyState"
import { ErrorState } from "../components/ErrorState"
import { EvidencePage } from "../components/EvidencePage"
import { FilterDropdown } from "../components/FilterDropdown"
import { LoadingSkeleton } from "../components/LoadingSkeleton"
import { ScopeRevisionBadge } from "../components/ScopeRevisionBadge"
import { StatusBadge } from "../components/StatusBadge"
import { useReadOnlyQuery } from "../hooks/useReadOnlyQuery"
import { dashboardClient, validEvidenceTimeRange } from "../services/client"
import { exportFilters } from "../services/csvExport"
import { auditDecisions, auditKinds, auditReasons } from "../services/contracts"
import type { AssessmentSummary, AuditEvent, AuditQuery } from "../services/contracts"

const defaultQuery: AuditQuery = { page: 1, page_size: 25, direction: "desc" }
const rejectedHostnames: AuditQuery = { ...defaultQuery, kind: "hostname_import", decision: "denied" }
const dateTime = new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "medium", timeZone: "UTC" })
const formatTime = (value: string) => `${dateTime.format(new Date(value))} UTC`
const kindLabels = {
  authorization: "Authorization", scope_revision: "Scope revision", target: "Target validation",
  dns: "DNS", peer: "Peer verification", redirect: "Redirect", hostname_import: "Hostname import",
  http_import: "HTTP import", port_import: "Port import", directory_import: "Directory import",
  cleanup: "Cleanup", unrecognized: "Unrecognized",
} as const
const decisionLabels = { allowed: "Allowed", denied: "Denied", unrecorded: "Unrecorded" } as const
const formatReason = (reason: AuditEvent["reason"]) => reason === "unrecognized" ? "Unrecognized" : reason
const kindOptions = auditKinds.map((value) => ({ value, label: kindLabels[value] }))
const decisionOptions = auditDecisions.map((value) => ({ value, label: decisionLabels[value] }))
const reasonOptions = auditReasons.map((value) => ({ value, label: value }))

function Decision({ allowed }: { allowed: AuditEvent["allowed"] }) {
  const decision = allowed === null ? "unrecorded" : allowed ? "allowed" : "denied"
  return <StatusBadge label={decisionLabels[decision]} tone={allowed === null ? "neutral" : allowed ? "success" : "danger"} />
}

export function Audit({ assessment, refreshVersion }: { assessment: AssessmentSummary; refreshVersion: number }) {
  const { state } = useLocation()
  const [query, setQuery] = useState(state?.hostnameRejections === true ? rejectedHostnames : defaultQuery)
  const [dates, setDates] = useState(emptyDateRange)
  const [selectedId, setSelectedId] = useState<number>()
  const [retries, setRetries] = useState(0)
  const { from, to } = utcDateBounds(dates)
  const validDates = validEvidenceTimeRange(from, to)
  const load = useCallback((signal: AbortSignal) => dashboardClient.audit(assessment, { ...query, from, to }, signal),
    [assessment, query, from, to])
  const result = useReadOnlyQuery(load, validDates, refreshVersion + retries)
  const selected = result.status === "ready" ? result.data.items.find((event) => event.event_id === selectedId) : undefined

  function updateQuery(change: Partial<AuditQuery>) {
    setSelectedId(undefined)
    setQuery((current) => ({ ...current, page: 1, ...change }))
  }

  const columns: Column<AuditEvent>[] = [
    { id: "occurred_at", label: "Timestamp (UTC)", sortValue: (row) => row.occurred_at, cell: (row) => <time dateTime={row.occurred_at}>{formatTime(row.occurred_at)}</time> },
    { id: "kind", label: "Event type", cell: (row) => <span className="cell-host"><ListChecks size={16} aria-hidden />{kindLabels[row.kind]}</span> },
    { id: "decision", label: "Decision", cell: (row) => <Decision allowed={row.allowed} /> },
    { id: "revision", label: "Scope revision", cell: () => <ScopeRevisionBadge revision={assessment.revision} /> },
    { id: "reason", label: "Reason code", className: "evidence-reason", cell: (row) => <span className="mono">{formatReason(row.reason)}</span> },
    { id: "assessment", label: "Assessment", cell: () => <span className="mono" title={assessment.assessment_id}>{assessment.assessment_id.slice(0, 8)}</span> },
  ]

  function auditRecords() {
    if (!validDates) return <p className="chart-empty" role="alert">Choose a valid UTC date range of at most 366 days.</p>
    if (result.status === "error") return <ErrorState title="Could not load audit records" description={result.message}
      onRetry={() => setRetries((version) => version + 1)} actionLabel="Retry" />
    if (result.status !== "ready") return <LoadingSkeleton label="Loading audit records…" />
    const { items, page, page_size, total } = result.data
    if (page > Math.max(1, Math.ceil(total / page_size))) return <ErrorState title="This page is no longer available"
      description="Return to the first page to continue reviewing retained events." onRetry={() => updateQuery({ page: 1 })} actionLabel="First page" />
    if (!items.length) {
      const filtered = Boolean(query.kind || query.decision || query.reason || from || to)
      return <EmptyState title={filtered ? "No matching audit records" : "No retained audit records"}
        description={filtered ? "Adjust the filters to see more events." : "No retained audit records are linked to this assessment and scope revision."} />
    }
    return <DataTable rows={items} columns={columns} label="Audit records" getId={(row) => String(row.event_id)}
      getLabel={(row) => `${kindLabels[row.kind]}, event ${row.event_id}`}
      onSelect={(row) => setSelectedId(row.event_id)} selectedId={selectedId === undefined ? undefined : String(selectedId)}
      server={{
        sort: { id: "occurred_at", direction: query.direction === "asc" ? "ascending" : "descending" },
        onSort: ({ direction }) => updateQuery({ direction: direction === "ascending" ? "asc" : "desc" }),
        page, size: page_size, total,
        onPageChange: (page) => updateQuery({ page }),
        onSizeChange: (page_size) => updateQuery({ page_size }),
      }} />
  }

  return <EvidencePage heading="Audit activity" description="Review retained events for the selected assessment and its pinned scope revision."
    title="Audit records"
    actions={<CsvExport request={{ assessment, dataset: "audit", query: exportFilters({ ...query, from, to }) }}
      enabled={result.status === "ready" && result.data.total > 0} current={validDates} />}
    toolbar={<>
      <FilterDropdown label="Event type" allLabel="All event types" value={query.kind ?? ""}
        options={kindOptions} onChange={(value) => updateQuery({ kind: auditKinds.find((kind) => kind === value) })} />
      <FilterDropdown label="Decision" allLabel="All decisions" value={query.decision ?? ""}
        options={decisionOptions} onChange={(value) => updateQuery({ decision: auditDecisions.find((decision) => decision === value) })} />
      <FilterDropdown label="Reason code" allLabel="All reason codes" value={query.reason ?? ""}
        options={reasonOptions} onChange={(value) => updateQuery({ reason: auditReasons.find((reason) => reason === value) })} />
      <DateRangeFilter value={dates} onChange={(value) => {
        setDates(value)
        updateQuery({})
      }} />
      <span className="muted">Pinned scope <ScopeRevisionBadge revision={assessment.revision} /></span>
    </>}
    drawer={selected && <DetailDrawer title={kindLabels[selected.kind]} subtitle="Audit event details" onClose={() => setSelectedId(undefined)}>
      <DetailFields fields={[
        ["Event ID", selected.event_id], ["Event type", selected.kind],
        ["Assessment", assessment.assessment_id], ["Scope ID", assessment.scope_id],
        ["Scope revision", <ScopeRevisionBadge revision={assessment.revision} />],
        ["Timestamp (UTC)", formatTime(selected.occurred_at)], ["Decision", <Decision allowed={selected.allowed} />],
        ["Reason code", formatReason(selected.reason)], ["Target", "Not recorded"],
      ]} />
    </DetailDrawer>}
  >{auditRecords()}</EvidencePage>
}
