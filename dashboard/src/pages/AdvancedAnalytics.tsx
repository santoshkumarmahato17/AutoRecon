import { useCallback, useState } from "react"
import type { FormEvent } from "react"
import { Link } from "react-router-dom"
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts"
import { DetailFields } from "../components/DetailDrawer"
import { ErrorState } from "../components/ErrorState"
import { LoadingSkeleton } from "../components/LoadingSkeleton"
import { Pagination } from "../components/Pagination"
import { useReadOnlyQuery } from "../hooks/useReadOnlyQuery"
import { analyticsPageSize, freshnessCategories, loadAnalytics } from "../services/advancedIntelligence"
import type { AnalyticsFilters, AnalyticsReport } from "../services/advancedIntelligence"
import { evidenceLocation } from "../services/assets"
import type { AssessmentSummary } from "../services/contracts"
import type { IntelligenceEvidence } from "../services/intelligenceEvidence"
import { HistoricalChangesSummary } from "./HistoricalChangesSummary"
import { Chart, countLabel, Metrics } from "./IntelligenceCharts"
import "./intelligence.css"
import "./advancedIntelligence.css"

const defaults: AnalyticsFilters = { start: "", end: "", recentDays: 30, staleDays: 90 }

const metrics = {
  assets: "Total assets", hostnames: "Total hostnames", http: "HTTP observations", ports: "Port observations",
  directories: "Directory observations", batches: "Import batches", accepted: "Accepted records", rejected: "Rejected records",
  duplicates: "Duplicate records", invalid: "Invalid records",
} as const
const lifecycle = { total: "Total assessments", active: "Active assessments", completed: "Completed assessments", archived: "Archived assessments" } as const
const statusLabels = { "2xx": "2xx success", "3xx": "3xx redirect", "4xx": "4xx client error", "5xx": "5xx server error", unknown: "Unknown statuses", other: "Other statuses" }
const groups = { activity: "Evidence and assessment activity", quality: "Import quality rates", http: "HTTP response trends", ports: "Reported port-state trends", freshness: "Freshness by observation day" } as const
const colors = ["#5de2c5", "#a6bfff", "#fbbd80", "#e799cf", "#a9d884", "#c7b5ed"]
const percent = new Intl.NumberFormat(undefined, { style: "percent", maximumFractionDigits: 1 })
const utcDay = (value: number) => new Date(value).toISOString().slice(0, 10)
const millisecondsPerDay = 86_400_000

function TrendPanel({ data }: { data: AnalyticsReport }) {
  const [group, setGroup] = useState<keyof typeof groups>("activity")
  const names = group === "activity" ? ["Observations", "Distinct reported hosts or targets", "Import batches", "Evidence by import date", "Assessment events"]
    : group === "quality" ? ["Rejection rate", "Duplicate rate"]
    : group === "http" ? Object.keys(statusLabels)
    : group === "ports" ? ["open", "closed", "filtered", "unknown", "other"]
    : Object.keys(freshnessCategories)
  const rows = [...data.trends].sort((a, b) => a.date.localeCompare(b.date)).map((row) => {
    const values = group === "activity" ? [row.evidence, row.assets, row.imports, row.importedEvidence, row.activity]
      : group === "quality" ? [row.rejectionRate, row.duplicateRate]
      : names.map((name) => row[group][name] ?? (Object.keys(row[group]).length ? 0 : null))
    return { date: row.date, time: Date.parse(row.date), ...Object.fromEntries(names.map((name, index) => [name, values[index]])) }
  })
  const plotted = rows.flatMap((row, index) => {
    const previous = rows[index - 1]
    const nextDay = (previous?.time ?? row.time) + millisecondsPerDay
    return nextDay < row.time ? [{ time: nextDay }, row] : [row]
  })
  const format = (value: number) => group === "quality" ? percent.format(value) : countLabel(value)
  const name = (value: string) => group === "http" ? statusLabels[value as keyof typeof statusLabels]
    : group === "freshness" ? freshnessCategories[value as keyof typeof freshnessCategories] : value
  return <section className="intel-panel">
    <h2>Recorded trends</h2>
    <div className="intel-controls"><label>Trend series<select value={group} onChange={(event) => setGroup(event.target.value as keyof typeof groups)}>
      {Object.entries(groups).map(([value, name]) => <option value={value} key={value}>{name}</option>)}
    </select></label></div>
    <p className="muted">Dates are UTC. Days without recorded data have no plotted values.</p>
    {data.limits.trendsTruncated && <p className="analysis-notice">The trend window is limited. Filter by date to review an earlier period.</p>}
    {rows.length ? <>
      <div className="intel-chart analysis-trend" aria-hidden="true"><ResponsiveContainer width="100%" height="100%"><LineChart data={plotted}>
        <CartesianGrid stroke="#304859" /><XAxis dataKey="time" type="number" scale="time" domain={["dataMin", "dataMax"]}
          tickFormatter={utcDay} stroke="#a9bbc9" minTickGap={36} />
        <YAxis allowDecimals={group === "quality"} tickFormatter={format} stroke="#a9bbc9" />
        <Tooltip labelFormatter={(value) => typeof value === "number" ? utcDay(value) : String(value)}
          formatter={(value) => typeof value === "number" ? format(value) : String(value ?? "Unavailable")}
          contentStyle={{ background: "#15222d", color: "#e7f0f5" }} />
        {names.map((key, index) => <Line key={key} dataKey={key} name={name(key)} stroke={colors[index]}
          strokeWidth={2} dot={{ r: 2 }} isAnimationActive={false} />)}
      </LineChart></ResponsiveContainer></div>
      <dl className="intel-legend">{names.map((key, index) => <div key={key}><dt style={{ color: colors[index] }}>{name(key)}</dt></div>)}</dl>
      <details><summary>View trend values</summary><div className="intel-table-wrap"><table className="intel-table">
        <caption>{groups[group]}</caption><thead><tr><th scope="col">UTC day</th>{names.map((key) => <th key={key} scope="col">{name(key)}</th>)}</tr></thead>
        <tbody>{rows.map((row) => <tr key={row.date}><th scope="row">{row.date}</th>{names.map((key) => {
          const value = (row as Record<string, unknown>)[key]
          return <td key={key}>{typeof value === "number" ? format(value) : "Unavailable"}</td>
        })}</tr>)}</tbody>
      </table></div></details>
    </> : <p className="muted">No dated activity is available for this selection.</p>}
  </section>
}

function EvidenceReference({ assessment, id, observation }: { assessment: AssessmentSummary; id: string; observation?: IntelligenceEvidence }) {
  if (observation) return <Link className="intel-batch" to={evidenceLocation(assessment, observation)}><code>{id}</code></Link>
  const batch = /^batch:([\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12})$/i.exec(id)
  if (batch) {
    const query = new URLSearchParams({ overviewAssessment: assessment.assessment_id, intelBatch: batch[1] })
    return <Link className="intel-batch" to={`/evidence?${query}`}><code>{id}</code></Link>
  }
  const match = /^(hostname|http|port|directory):[\da-f]+$/i.exec(id)
  if (!match) return <code>{id}</code>
  const query = new URLSearchParams({ overviewAssessment: assessment.assessment_id, intelRecord: id, intelKind: match[1] })
  return <Link className="intel-batch" to={`/evidence?${query}`}><code>{id}</code></Link>
}

function Findings({ title, items, assessment }: { title: string; items: AnalyticsReport["issues"]; assessment: AssessmentSummary }) {
  return <section className="intel-panel"><h2>{title}</h2>
    {items.length ? <ul className="intel-insights">{items.map((item) => <li key={item.id}>
      <span className="intel-tag">{item.priority}</span><h3>{item.title}</h3><p>{item.description}</p>
      <p>{item.rule === "high_rejection_rate" ? percent.format(item.metric) : countLabel(item.metric)} · {item.basis === "window" ? "Reviewed window" : "Recorded total"}</p>
      {item.sources.length > 0 && <p>Sources: {item.sources.join(", ")}</p>}
      <p>{item.action}</p>
      {item.records.length > 0 && <ul className="analysis-references">{item.records.map((id) => <li key={id}>
        <EvidenceReference assessment={assessment} id={id} observation={item.evidence.find((row) => row.id === id)} />
      </li>)}</ul>}
      <small>Rule: {item.rule} · <code>{item.id}</code></small>
      <small>Assessment {assessment.assessment_id} · <time dateTime={item.generatedAt}>{item.generatedAt}</time></small>
    </li>)}</ul> : <p className="muted">No rules triggered for the available data.</p>}
  </section>
}

function Summary({ data, assessment, assessments, refreshVersion }: {
  data: AnalyticsReport; assessment: AssessmentSummary; assessments: AssessmentSummary[]; refreshVersion: number;
}) {
  const query = new URLSearchParams({ overviewAssessment: assessment.assessment_id, comparison: "historical" })
  return <section className="intel-panel">
    <h2>Analyst summary</h2>
    <DetailFields fields={[
      ["Assessment", assessment.assessment_id], ["Pinned scope revision", assessment.revision], ["Scope approval status", data.scope.status],
      ["Scope approved UTC", data.scope.approved ?? "Unavailable"], ["Scope expires UTC", data.scope.expires ?? "Unavailable"],
      ["Approved domains", data.scope.domains.join(", ") || "None recorded"],
      ["Recorded window", data.start || data.end ? `${data.start ?? "Earliest"} – ${data.end ?? "Latest"} UTC` : "All retained dates"],
      ["Asset total", countLabel(data.counts.assets)], ["Evidence categories with records", `${Object.values(data.categories).filter((value) => (value ?? 0) > 0).length}`],
      ["Accepted records", countLabel(data.counts.accepted)], ["Rejected records", countLabel(data.counts.rejected)],
      ["Duplicate records", countLabel(data.counts.duplicates)], ["Review issues", countLabel(data.issues.length)],
      ["Import provenance", data.limits.batchHistory ? "Recorded batch history available" : "Batch history unavailable"],
    ]} />
    {data.insights.length > 0 && <div><h3>Next review actions</h3><ul>{[...new Set(data.insights.map((item) => item.action))].slice(0, 4).map((action) => <li key={action}>{action}</li>)}</ul></div>}
    <HistoricalChangesSummary assessment={assessment} assessments={assessments}
      filters={{ start: data.start ?? "", end: data.end ?? "" }} refreshVersion={refreshVersion} />
    <Link className="intel-batch" to={`/compare?${query}`}>Review historical changes</Link>
  </section>
}

export function DateInputs({ start, end }: { start: string; end: string }) {
  return <>
    <label>From date (UTC)<input name="start" type="date" defaultValue={start} max="9999-12-30" /></label>
    <label>To date (UTC)<input name="end" type="date" defaultValue={end} max="9999-12-30" /></label>
  </>
}

export function dateRange(form: FormData) {
  return { start: String(form.get("start") ?? ""), end: String(form.get("end") ?? "") }
}

export function invalidDateRange(start: string, end: string) {
  return Boolean(start && end && (start > end || Date.parse(end) - Date.parse(start) > 365 * millisecondsPerDay))
}

export function AdvancedAnalytics({ assessment, assessments, refreshVersion }: {
  assessment: AssessmentSummary; assessments: AssessmentSummary[]; refreshVersion: number;
}) {
  const [filters, setFilters] = useState(defaults)
  const [page, setPage] = useState(1)
  const [retry, setRetry] = useState(0)
  const [error, setError] = useState("")
  const load = useCallback((signal: AbortSignal) => loadAnalytics(assessment, filters, page, signal), [assessment, filters, page])
  const result = useReadOnlyQuery(load, true, refreshVersion + retry)

  function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    const dates = dateRange(form)
    const recentDays = Number(form.get("recentDays"))
    const staleDays = Number(form.get("staleDays"))
    if (invalidDateRange(dates.start, dates.end)) { setError("Choose a chronological UTC range of up to 366 days."); return }
    if (recentDays >= staleDays) { setError("The stale threshold must exceed the recent threshold."); return }
    setError(""); setPage(1); setFilters({ ...dates, recentDays, staleDays })
  }
  const data = result.status === "ready" ? result.data : undefined
  return <>
    <section className="intel-panel">
      <h2>Advanced analytics</h2>
      <form className="intel-controls analysis-form" onSubmit={apply}>
        <DateInputs start={filters.start} end={filters.end} />
        <label>Recent threshold (days)<input type="number" name="recentDays" min={1} max={3650} required defaultValue={filters.recentDays} /></label>
        <label>Stale threshold (days)<input type="number" name="staleDays" min={2} max={3650} required defaultValue={filters.staleDays} /></label>
        <button className="control-button" type="submit">Apply analytics filters</button>
      </form>
      {error && <p role="alert">{error}</p>}
    </section>
    {result.status === "loading" && <LoadingSkeleton label="Loading advanced analytics…" />}
    {result.status === "error" && <ErrorState title="Could not load advanced analytics" description={result.message}
      onRetry={() => setRetry((value) => value + 1)} actionLabel="Retry" />}
    {data && <>
      <Summary data={data} assessment={assessment} assessments={assessments} refreshVersion={refreshVersion} />
      <Metrics data={[...Object.entries(lifecycle).map(([key, label]) => [label, data.assessments[key] ?? null] as const),
        ...((data.assessments.unknown ?? 0) > 0 ? [["Unrecorded lifecycle", data.assessments.unknown] as const] : []),
        ...((data.assessments.cancelled ?? 0) > 0 ? [["Cancelled assessments", data.assessments.cancelled] as const] : []),
        ...Object.entries(metrics).map(([key, label]) => [label, data.counts[key] ?? null] as const)]} />
      {data.limits.assetTruncated && <p className="analysis-notice">Asset statistics cover a window of up to {data.limits.assets} evidence records.</p>}
      <div className="intel-grid">
        <Chart title="Evidence by category" values={Object.entries(data.categories)} />
        <Chart title="Evidence by source" values={Object.entries(data.sources)} />
        <Chart title="Evidence by assessment" values={Object.entries(data.assessmentDistribution).map(([id, value]) => {
          const revision = assessments.find((entry) => entry.assessment_id === id)?.revision
          return [`Assessment ${id.slice(0, 8)}${revision === undefined ? "" : ` · rev ${revision}`}`, value]
        })} />
        <Chart title="Evidence by validation outcome" values={Object.entries(data.validation)} />
        <Chart title="HTTP response categories" values={Object.entries(data.http).map(([key, value]) => [statusLabels[key as keyof typeof statusLabels] ?? key, value])} />
        <Chart title="Reported port states" values={Object.entries(data.ports)} />
        <Chart title="Reported directory responses" values={Object.entries(data.directories).map(([key, value]) => [statusLabels[key as keyof typeof statusLabels] ?? key, value])} />
        <Chart title="Evidence by age" values={Object.entries(data.freshness.counts).map(([key, value]) => [freshnessCategories[key as keyof typeof freshnessCategories] ?? key, value])} />
      </div>
      {data.limits.assessmentDistributionTruncated && <p className="analysis-notice">The assessment distribution shows a bounded set of assessments.</p>}
      <p className="muted">HTTP responses, port states, and directory responses describe imported observations.</p>
      <TrendPanel data={data} />
      <section className="intel-panel"><h2>Evidence freshness</h2>
        <p className="muted">Age is based on recorded timestamps. Evidence age describes coverage at the time of recording.</p>
        {!data.freshness.items.length ? <p className="muted">No evidence matches this page.</p> : <div className="intel-table-wrap"><table className="intel-table">
          <caption>Recorded evidence age</caption><thead><tr>{["Evidence", "Associated asset", "Source", "Recorded UTC", "Age", "Category"].map((label) => <th key={label} scope="col">{label}</th>)}</tr></thead>
          <tbody>{data.freshness.items.map((row) => <tr key={row.id}>
            <th scope="row"><Link className="intel-batch" to={evidenceLocation(assessment, {
              id: row.id, kind: row.kind, hostname: row.hostname, source: row.source, batch_id: row.batchId,
              timestamp: row.recordedAt, original: null, normalized: null, status: null, state: null, port: null, origin: null,
            })}>{row.id}</Link></th><td>{row.asset ?? "Unavailable"}</td>
            <td>{row.source ?? "Unavailable"}</td><td>{row.recordedAt ?? "Unavailable"}</td><td>{row.age === null ? "Unknown" : `${row.age} days`}</td>
            <td>{freshnessCategories[row.category]}</td>
          </tr>)}</tbody>
        </table></div>}
        {data.freshness.total > 0 && <Pagination page={page} size={analyticsPageSize} total={data.freshness.total}
          onChange={setPage} maxPage={10_000} label="Freshness evidence pagination" />}
      </section>
      {data.limits.qualityTruncated && <p className="analysis-notice">Record-based quality rules reviewed up to {data.limits.quality} evidence records.</p>}
      <Findings title="Data quality" items={data.issues} assessment={assessment} />
      <Findings title="Intelligence insights" items={data.insights} assessment={assessment} />
    </>}
  </>
}
