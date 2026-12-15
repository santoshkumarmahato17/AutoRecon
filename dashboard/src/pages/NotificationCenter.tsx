import { AlertOctagon, Bell, BellRing, CircleAlert, TriangleAlert } from "lucide-react"
import { useCallback, useEffect, useMemo, useState } from "react"
import type { FormEvent } from "react"
import { Link } from "react-router-dom"
import { invalidDateRange } from "../components/DateRangeFilter"
import { DetailDrawer, DetailFields } from "../components/DetailDrawer"
import { EmptyState } from "../components/EmptyState"
import { ErrorState } from "../components/ErrorState"
import { LoadingSkeleton } from "../components/LoadingSkeleton"
import { Pagination } from "../components/Pagination"
import { StatCard } from "../components/StatCard"
import { StatusBadge } from "../components/StatusBadge"
import { useReadOnlyQuery } from "../hooks/useReadOnlyQuery"
import { isAssessmentId, isTimestamp } from "../services/contracts"
import type { AssessmentSummary } from "../services/contracts"
import { categories, loadMonitoring, reportOutcomeEvents, severities, sources, statuses } from "../services/monitoring"
import type { MonitoringEvent } from "../services/monitoring"
import { reportHistory } from "../services/reports"
import "./intelligence.css"
import "./notificationCenter.css"

const empty = { severity: "", category: "", source: "", status: "", q: "", start: "", end: "", order: "newest" }
const pageSize = 15
const summaryIcons = [Bell, BellRing, TriangleAlert, CircleAlert, AlertOctagon]
const formatLabel = (value: string) => value ? value[0].toUpperCase() + value.slice(1).replaceAll("_", " ") : ""
const utcFormat = new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "medium", timeZone: "UTC" })
const formatTime = (value: string) => `${utcFormat.format(new Date(value))} UTC`
const severityTone = { info: "neutral", success: "success", warning: "warning", error: "danger", critical: "danger" } as const
const readiness = {
  not_configured: "Select a local assessment database when starting the API.",
  unavailable: "The local assessment database cannot currently be opened.",
  incompatible: "The selected database format or schema is unsupported.",
}
const serverSources = new Set(["", "audit", "batch", "approval", "cli"])

function options(values: readonly string[], all: string) {
  return <><option value="">{all}</option>{values.map((value) =>
    <option key={value} value={value}>{formatLabel(value)}</option>,
  )}</>
}

function relatedLink(event: MonitoringEvent) {
  if (!event.assessmentId) return event.category === "reporting"
    ? { to: "/reports", text: "Open reports" }
    : { to: "/system", text: "Open System Health" }
  const query = new URLSearchParams({ overviewAssessment: event.assessmentId })
  if (event.batchId) {
    query.set("intelBatch", event.batchId)
    return { to: `/evidence?${query}`, text: "Open import batch evidence" }
  }
  if (event.source === "approval") return { to: `/?${query}`, text: "Review pinned scope" }
  return { to: `/audit?${query}`, text: "Open assessment audit" }
}

function MonitoringDetails({ event, close }: { event: MonitoringEvent; close: () => void }) {
  const link = relatedLink(event)
  return <DetailDrawer title={event.title} subtitle={formatLabel(event.eventType)} onClose={close}>
    <p>{event.description}</p>
    <DetailFields fields={[
      ["Severity", formatLabel(event.severity)], ["Category", formatLabel(event.category)],
      ["Notification status", event.eventType === "notification" || (event.outcome && !["started", "replayed"].includes(event.outcome))
        ? formatLabel(event.status) : "Not applicable"],
      [event.timestampKind === "deadline" ? "Approval deadline" : "Recorded time", formatTime(event.timestamp)],
      ["Assessment", event.assessmentId ?? "Local installation"], ["Pinned scope revision", event.revision ?? "Not applicable"],
      ["Source", event.source === "cli" ? "CLI journal" : formatLabel(event.source)],
      ["Source reference", event.reference], ["Import batch", event.batchId ?? "Unavailable"],
      ...(event.attemptId ? [["Operation attempt", event.attemptId] as [string, string]] : []),
      ["Event ID", <code key="event-id">{event.id}</code>],
      ["Rule", event.ruleId], ["Suggested action", event.action],
    ]} />
    <Link className="control-button" to={link.to}>{link.text}</Link>
  </DetailDrawer>
}

function SessionReports({ assessmentId, assessments, filters }: {
  assessmentId?: string; assessments: AssessmentSummary[]; filters: typeof empty;
}) {
  const bindings = new Map(assessments.map((item) => [item.assessment_id, item.revision]))
  const events = [
    ...reportHistory().map((item) => ({
      id: `report:${item.id}:${item.format}`, assessmentId: item.assessmentId, revision: item.scopeRevision,
      timestamp: item.generatedAt, title: "Report generation completed", severity: "success" as const,
      description: "The dashboard generated an export in this browser tab.",
    })),
    ...reportOutcomeEvents(),
  ].filter((item) => isAssessmentId(item.assessmentId) && isTimestamp(item.timestamp)
      && bindings.get(item.assessmentId) === item.revision && (!assessmentId || assessmentId === item.assessmentId)
      && (!filters.severity || filters.severity === item.severity)
      && (!filters.start || new Date(item.timestamp).toISOString().slice(0, 10) >= filters.start)
      && (!filters.end || new Date(item.timestamp).toISOString().slice(0, 10) <= filters.end)
      && (!filters.q || `${item.title} ${item.description}`.toLowerCase().includes(filters.q.toLowerCase())))
    .sort((a, b) => (filters.order === "newest" ? -1 : 1) * (Date.parse(a.timestamp) - Date.parse(b.timestamp)))
  return <section className="intel-panel"><h2>Reports in this tab</h2>
    <p className="muted">Generated exports and verification outcomes observed in this browser tab.</p>
    {events.length ? <ul className="monitoring-list">{events.map((event) => <li key={event.id}>
      <div className="monitoring-row">
        <div><h3>{event.title}</h3><p>{event.description}</p></div>
        <StatusBadge label={formatLabel(event.severity)} tone={severityTone[event.severity]} />
      </div>
      <div className="monitoring-meta"><time dateTime={event.timestamp}>{formatTime(event.timestamp)}</time>
        <Link to={`/reports?overviewAssessment=${event.assessmentId}`}>Open reports</Link></div>
    </li>)}</ul> : <p>No matching report events in this tab.</p>}
  </section>
}

export function NotificationCenter({ assessmentId, assessments, refreshVersion }: {
  assessmentId?: string; assessments: AssessmentSummary[]; refreshVersion: number;
}) {
  const [view, setView] = useState<"notifications" | "timeline">("notifications")
  const [draft, setDraft] = useState(empty)
  const [filters, setFilters] = useState(empty)
  const [page, setPage] = useState(1)
  const [cycle, setCycle] = useState(0)
  const [issue, setIssue] = useState("")
  const [current, setCurrent] = useState<MonitoringEvent>()
  const [lastSuccess, setLastSuccess] = useState<string>()
  const [interval, setIntervalSeconds] = useState(60)
  const selectedValid = assessmentId === undefined || isAssessmentId(assessmentId)
  const retained = serverSources.has(filters.source)
  const parameters = useMemo(() => {
    const query = new URLSearchParams({ view, page: String(page), page_size: String(pageSize) })
    if (assessmentId) query.set("assessment", assessmentId)
    if (retained) {
      for (const [key, value] of Object.entries(filters)) if (value) query.set(key, value)
    } else {
      // Obtain only current readiness when viewing tab-local or system records.
      query.set("source", "approval")
      query.set("status", "reviewed")
    }
    return query
  }, [assessmentId, filters, page, retained, view])
  const load = useCallback((signal: AbortSignal) => loadMonitoring(parameters, signal), [parameters])
  const result = useReadOnlyQuery(load, selectedValid, refreshVersion + cycle)
  const data = result.status === "ready" ? result.data : undefined
  useEffect(() => {
    if (data) {
      setLastSuccess(data.checkedAt)
      setIntervalSeconds(data.refreshSeconds)
    }
  }, [data])
  const settled = result.status === "ready" || result.status === "error"
  useEffect(() => {
    if (!settled) return
    let timer: ReturnType<typeof setTimeout> | undefined
    function schedule() {
      clearTimeout(timer)
      if (document.visibilityState === "visible") {
        timer = setTimeout(() => setCycle((value) => value + 1), interval * 1000)
      }
    }
    document.addEventListener("visibilitychange", schedule)
    schedule()
    return () => {
      clearTimeout(timer)
      document.removeEventListener("visibilitychange", schedule)
    }
  }, [cycle, interval, settled])

  function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (invalidDateRange(draft.start, draft.end)) {
      setIssue("Choose a chronological UTC range of up to 366 days.")
      return
    }
    setIssue("")
    setPage(1)
    setCurrent(undefined)
    setFilters({ ...draft, q: draft.q.trim() })
  }
  function changeView(next: typeof view) {
    setView(next)
    setPage(1)
    setCurrent(undefined)
    if (next === "timeline") {
      setFilters((prior) => ({ ...prior, status: "" }))
      setDraft((prior) => ({ ...prior, status: "" }))
    }
  }
  function reset() {
    setDraft(empty); setFilters(empty); setIssue(""); setPage(1); setCurrent(undefined)
  }

  if (!selectedValid) return <EmptyState title="Assessment unavailable" description="Choose an assessment from the selector." />
  const showReports = (!filters.category || filters.category === "reporting") && (!filters.source || filters.source === "report")
    && (!filters.status || filters.status === "new")
  const showReadiness = (!filters.category || filters.category === "database" || filters.category === "system")
    && (!filters.source || filters.source === "readiness")
  return <div className="intelligence monitoring">
    <section className="intel-panel">
      <div className="monitoring-row">
        <div><h2>Event monitoring</h2><p className="muted">Refreshes every {interval} seconds while this page is visible.</p></div>
        <button type="button" className="control-button" disabled={!settled} onClick={() => setCycle((value) => value + 1)}>Refresh monitoring</button>
      </div>
      <p className="muted" role="status">Last successful refresh {lastSuccess
        ? <time dateTime={lastSuccess}>{formatTime(lastSuccess)}</time> : "pending"}</p>
      <div className="intel-controls" role="group" aria-label="Monitoring view">
        <button type="button" className="control-button" aria-pressed={view === "notifications"} onClick={() => changeView("notifications")}>Notifications</button>
        <button type="button" className="control-button" aria-pressed={view === "timeline"} onClick={() => changeView("timeline")}>Event timeline</button>
      </div>
      <form className="intel-controls" onSubmit={apply}>
        <label>Search events<input type="search" maxLength={120} value={draft.q} onChange={(event) => setDraft({ ...draft, q: event.target.value })} /></label>
        <label>Severity<select value={draft.severity} onChange={(event) => setDraft({ ...draft, severity: event.target.value })}>{options(severities, "All severities")}</select></label>
        <label>Category<select value={draft.category} onChange={(event) => setDraft({ ...draft, category: event.target.value })}>{options(categories, "All categories")}</select></label>
        <label>Event source<select value={draft.source} onChange={(event) => setDraft({ ...draft, source: event.target.value })}>{options(sources, "All sources")}</select></label>
        {view === "notifications" && <label>Status<select value={draft.status} onChange={(event) => setDraft({ ...draft, status: event.target.value })}>{options(statuses, "All statuses")}</select></label>}
        <label>From date (UTC)<input type="date" max="9999-12-30" value={draft.start} onChange={(event) => setDraft({ ...draft, start: event.target.value })} /></label>
        <label>To date (UTC)<input type="date" max="9999-12-30" value={draft.end} onChange={(event) => setDraft({ ...draft, end: event.target.value })} /></label>
        <label>Sort order<select value={draft.order} onChange={(event) => setDraft({ ...draft, order: event.target.value })}><option value="newest">Newest first</option><option value="oldest">Oldest first</option></select></label>
        <button type="submit" className="control-button">Apply event filters</button>
        <button type="button" className="control-button" onClick={reset}>Clear filters</button>
      </form>
      {issue && <p role="alert">{issue}</p>}
    </section>
    {result.status === "error" && <ErrorState title="Could not refresh event monitoring" description={result.message}
      actionLabel="Retry" onRetry={() => setCycle((value) => value + 1)} />}
    {data?.databaseStatus !== undefined && data.databaseStatus !== "ready" &&
      <section className="intel-panel"><h2>Database unavailable</h2><p role="alert">{readiness[data.databaseStatus]}</p>
        <Link to="/system">Open System Health</Link></section>}
    {data?.journalStatus === "unavailable" &&
      <p role="alert">The configured shared event journal could not be read.</p>}
    {showReadiness && data?.databaseStatus === "ready" && !retained &&
      <section className="intel-panel"><h2>Current readiness</h2><p>The local API responded and the configured database is available.</p>
        <Link to="/system">Open System Health</Link></section>}
    {retained && result.status === "loading" && <LoadingSkeleton label="Loading monitoring events" />}
    {retained && data && (data.databaseStatus === "ready" || data.total > 0) && <>
      <section className="monitoring-summary" aria-label={view === "timeline" ? "Event totals" : "Notification totals"}>
        {data.counts.map(({ key, count }, index) => <StatCard key={key} label={formatLabel(key)}
          value={count} icon={summaryIcons[index]} />)}
      </section>
      <section className="intel-panel">
        <h2>{view === "timeline" ? "Retained event timeline" : "Recent notifications"}</h2>
        {data.limited && <p className="muted">Showing the newest retained source window. Narrow the dates or select an assessment to review more events.</p>}
        {data.invalidRecords > 0 && <p role="alert">{data.invalidRecords} retained records could not be interpreted.</p>}
        {data.items.length > 0 ? <ul className="monitoring-list">{data.items.map((event) => <li key={event.id}>
          <div className="monitoring-row">
            <div><button type="button" className="monitoring-title" onClick={() => setCurrent(event)}>{event.title}</button>
              <p>{event.description}</p></div>
            <StatusBadge label={formatLabel(event.severity)} tone={severityTone[event.severity]} />
          </div>
          <div className="monitoring-meta">
            <span>{formatLabel(event.category)} · {formatLabel(event.eventType)}</span>
            <span>{event.assessmentId ? `Assessment ${event.assessmentId.slice(0, 8)} · Rev ${event.revision}` : "Local installation"}</span>
            <time dateTime={event.timestamp}>{event.timestampKind === "deadline" && "Deadline "}{formatTime(event.timestamp)}</time>
          </div>
        </li>)}</ul> : <EmptyState title={data.total > 0 ? "Page no longer available" : "No matching events"}
          description={data.total > 0 ? "Return to the first page to review available events." : "Adjust the filters or choose a different assessment."} />}
        {data.total > 0 && <Pagination page={page} size={pageSize} total={data.total} onChange={setPage} />}
        {data.total > 0 && data.items.length === 0 && <button className="control-button" onClick={() => setPage(1)}>First page</button>}
      </section>
    </>}
    {showReports && <SessionReports assessmentId={assessmentId} assessments={assessments} filters={filters} />}
    {current && <MonitoringDetails event={current} close={() => setCurrent(undefined)} />}
  </div>
}
