import { useCallback, useState } from "react"
import { Link } from "react-router-dom"
import { version } from "../../package.json"
import { Activity, ArrowRight, Database, Info, Layers3, ShieldCheck } from "lucide-react"
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts"
import { DetailDrawer, DetailFields } from "../components/DetailDrawer"
import { EmptyState } from "../components/EmptyState"
import { ErrorState } from "../components/ErrorState"
import { LoadingSkeleton } from "../components/LoadingSkeleton"
import { useReadOnlyQuery } from "../hooks/useReadOnlyQuery"
import type { AssessmentSummary } from "../services/contracts"
import { loadIntelligence, loadSystemHealth } from "../services/intelligence"
import type { Count, Intelligence, TimelineEvent } from "../services/intelligence"
import { evidenceKinds, loadIntelligenceEvidence } from "../services/intelligenceEvidence"
import type { EvidencePage, IntelligenceEvidence } from "../services/intelligenceEvidence"
import { Chart, Metrics, countLabel as number } from "./IntelligenceCharts"
import "./intelligence.css"

type Props = { assessment: AssessmentSummary; refreshVersion: number }
type View = "overview" | "workflow" | "analytics" | "timeline" | "comparison"
const evidenceLabels = { hostnames: "Accepted hostnames", http: "HTTP observations", ports: "Port observations", directories: "Directory observations" } as const
const qualityLabels = { accepted: "Accepted", rejected: "Rejected", duplicates: "Duplicates", invalid: "Invalid" } as const
const assessmentLabels = { active: "Active", completed: "Completed", cancelled: "Cancelled", archived: "Archived", unknown: "Unknown" } as const
const unavailable = "Status unavailable — insufficient recorded evidence."
const label = (value: string) => value.replaceAll("_", " ")
const when = (value: string | null) => value ? new Date(value).toLocaleString() : "Unavailable"
const evidenceMetrics = (data: Intelligence) => Object.entries(evidenceLabels).map(([key, name]) => [name, data.counts[key as keyof typeof evidenceLabels]] as const)
const qualityMetrics = (data: Intelligence) => Object.entries(qualityLabels).map(([key, name]) => [name, data.counts[key as keyof typeof qualityLabels]] as const)
const assessmentMetrics = (data: Intelligence) => Object.entries(assessmentLabels).map(([key, name]) => [name, data.assessments[key as keyof typeof assessmentLabels]] as const)

function ActivityChart({ data }: { data: Intelligence }) {
  return <section className="intel-panel">
    <h2>Recorded activity over time</h2>
    {data.activity_limited && <p className="muted">Showing the latest 90 days with recorded activity.</p>}
    {!data.activity.length ? <p className="muted">No dated activity available.</p> : <>
      <div className="intel-chart" aria-hidden="true"><ResponsiveContainer width="100%" height="100%">
        <LineChart data={data.activity} margin={{ left: -14, right: 12, top: 10 }}>
          <CartesianGrid stroke="#304859" /><XAxis dataKey="date" stroke="#a9bbc9" minTickGap={32} />
          <YAxis allowDecimals={false} stroke="#a9bbc9" /><Tooltip contentStyle={{ background: "#15222d", color: "#e7f0f5" }} />
          <Line dataKey="imports" name="Import batches" stroke="#5de2c5" strokeWidth={2} isAnimationActive={false} />
          <Line dataKey="evidence" name="Observations" stroke="#a6bfff" strokeWidth={2} isAnimationActive={false} />
        </LineChart>
      </ResponsiveContainer></div>
      <div className="intel-series-key"><span>● Import batches</span><span>● Observations</span></div>
      <details><summary>View activity as a table</summary><div className="intel-table-wrap"><table className="intel-table">
        <thead><tr><th>Day</th><th>Import batches</th><th>Observations</th></tr></thead>
        <tbody>{data.activity.map((entry) => <tr key={entry.date}><td>{entry.date}</td><td>{number(entry.imports)}</td><td>{number(entry.evidence)}</td></tr>)}</tbody>
      </table></div></details>
    </>}
  </section>
}

function Events({ entries, assessmentId }: { entries: TimelineEvent[]; assessmentId: string }) {
  return !entries.length ? <p className="muted">No recorded activity matches this view.</p> : <ol className="intel-events">
    {entries.map((event) => <li key={event.id}>
      <div><strong>{label(event.category)}</strong><time dateTime={event.timestamp}>{when(event.timestamp)}</time></div>
      <p>{[event.outcome, event.reason].filter(Boolean).map((value) => label(value!)).join(" · ") || "No outcome recorded."}</p>
      {event.batch_id && <Link className="intel-batch" to={{
        pathname: "/evidence", search: new URLSearchParams({ overviewAssessment: assessmentId, intelBatch: event.batch_id }).toString(),
      }}><code>Batch {event.batch_id}</code></Link>}
    </li>)}
  </ol>
}

function Overview({ data }: { data: Intelligence }) {
  return <>
    <section className="intel-banner"><div>
      <span className="intel-tag"><ShieldCheck size={15} aria-hidden /> Pinned scope revision {data.revision}</span>
      <h2>Assessment intelligence</h2><p>Imported observations, validation results, and recorded assessment activity.</p>
      <div className="intel-binding"><code>{data.assessment_id}</code><span>{data.state ? label(data.state) : "Lifecycle unavailable"}</span></div>
    </div><div className="intel-latest"><Activity size={19} aria-hidden /><span>Latest recorded activity</span><strong>{when(data.latest_activity)}</strong></div></section>
    <Metrics data={[["Total assessments", data.assessments.total], ["Active assessments", data.assessments.active], ["Completed assessments", data.assessments.completed], ["Archived assessments", data.assessments.archived], ...evidenceMetrics(data), ["Import batches", data.counts.batches], ["Rejected records", data.counts.rejected], ["Duplicate records", data.counts.duplicates]]} />
    <div className="intel-grid">
      <Chart title="Evidence distribution" values={evidenceMetrics(data)} />
      <Chart title="HTTP status distribution" values={Object.entries(data.http_status)} />
      <Chart title="Reported port states" values={Object.entries(data.port_states)} />
      <Chart title="Assessment status distribution" values={assessmentMetrics(data)} />
      <ActivityChart data={data} />
      <section className="intel-panel"><h2>Recent recorded activity</h2><Events entries={data.timeline.slice(0, 5)} assessmentId={data.assessment_id} /></section>
    </div>
  </>
}

const stages = [
  ["Authorization and approval", "An acknowledged scope revision binds the assessment to its approved boundaries."],
  ["Scope validation", "Targets are checked against the pinned scope and exclusions during evidence import."],
  ["Evidence import", "Operators supply local evidence files using the CLI."],
  ["Evidence validation", "Records are normalized and checked against evidence schema and scope."],
  ["Duplicate detection", "Canonical record fingerprints support retry and duplicate handling."],
  ["Bounded processing", "File processing uses bounded batches and optional worker concurrency."],
  ["Database persistence", "Accepted records, import batches, and audit outcomes are stored transactionally."],
  ["Evidence analysis", "Analysts interpret recorded observations and data-quality signals."],
  ["Report generation", "The CLI can export a report bundle. Report generation is not stored as an assessment event."],
  ["Assessment completion", "An explicit lifecycle transition can complete or archive the assessment."],
] as const

function Workflow({ data }: { data: Intelligence }) {
  const [selected, setSelected] = useState<number>()
  const hasBatch = (data.counts.batches ?? 0) > 0
  const stored = evidenceMetrics(data).some(([, value]) => (value ?? 0) > 0)
  const approval = data.timeline.find((item) => item.category === "authorization" && item.reason === "assessment_acknowledged" && item.outcome === "allowed")
  const reviewed = data.timeline.some((item) => item.category === "target" && item.outcome === "allowed")
  const completed = data.timeline.find((item) => item.reason === "assessment_completed" && item.outcome === "allowed")
  const terminal = data.state === "completed" || completed !== undefined
  const validated = hasBatch || data.timeline.some((item) => item.category.endsWith("_import") && item.outcome === "allowed")
  const recorded = [Boolean(approval || data.created_at), reviewed, validated, validated, (data.counts.duplicates ?? 0) > 0, false, stored || hasBatch, false, false, terminal]
  return <>
    <section className="intel-panel"><h2>Evidence processing workflow</h2>
      <p className="muted">Stages describe the offline pipeline. Completion indicators appear only where supporting records are available.</p>
      <ol className="intel-workflow">{stages.map(([title], index) => <li key={title}>
        <button type="button" className={recorded[index] ? "intel-stage recorded" : "intel-stage"} onClick={() => setSelected(index)}>
          <span className="intel-stage-index">{index + 1}</span><span><strong>{title}</strong><small>{recorded[index] ? "Completed · recorded evidence" : unavailable}</small></span><ArrowRight size={16} aria-hidden />
        </button>
      </li>)}</ol>
    </section>
    {selected !== undefined && <DetailDrawer title={stages[selected][0]} subtitle="Workflow stage" onClose={() => setSelected(undefined)}>
      <p>{stages[selected][1]}</p>
      <DetailFields fields={[
        ["Status", recorded[selected] ? "Completed · recorded evidence" : unavailable],
        ["Assessment", <code key="id">{data.assessment_id}</code>], ["Pinned revision", data.revision],
        ["Recorded start", selected === 0 ? when(approval?.timestamp ?? data.created_at) : "Unavailable"],
        ["Recorded completion", selected === 9 ? when(completed?.timestamp ?? null) : "Unavailable"],
        ["Import batches", [2, 3, 4, 6].includes(selected) ? number(data.counts.batches) : "Unavailable"],
        ["Rejected records", selected === 3 ? number(data.counts.rejected) : "Unavailable"],
      ]} />
      <h3>Related recorded events</h3>
      <Events entries={data.timeline.filter((item) => selected === 0 ? /authoriz|approv|scope/.test(item.category) : selected === 1 ? item.category === "target" : selected === 9 ? /assessment|lifecycle/.test(item.category) : [2, 3, 4, 6].includes(selected) && (Boolean(item.batch_id) || item.category.endsWith("_import"))).slice(0, 8)} assessmentId={data.assessment_id} />
    </DetailDrawer>}
  </>
}

export function insights(data: Intelligence) {
  const rejected = data.counts.rejected
  const accepted = data.counts.accepted
  const duplicates = data.counts.duplicates
  const reviewed = rejected != null && accepted != null && duplicates != null ? rejected + accepted + duplicates : 0
  const unknown = data.port_states.unknown ?? 0
  const missing = evidenceMetrics(data).filter(([, value]) => value === 0).map(([name]) => name)
  return [
    ...(reviewed > 0 && rejected != null && rejected / reviewed >= .2 ? [{ title: "High rejection share", priority: "Review", measure: `${rejected} of ${reviewed} imported records were rejected.`, reference: "Import batch outcomes", action: "Review rejection reasons and confirm the input scope and format." }] : []),
    ...(duplicates != null && duplicates > 0 ? [{ title: "Duplicate input records", priority: "Information", measure: `${duplicates} duplicate records were reported by import batches.`, reference: "Import batch outcomes", action: "Check repeated sources and canonical fingerprints before reimporting." }] : []),
    ...(unknown > 0 ? [{ title: "Unknown port states", priority: "Review", measure: `${unknown} observations were supplied with an unknown state.`, reference: "Reported port-state distribution", action: "Check provenance and obtain clarification from the evidence source." }] : []),
    ...(missing.length ? [{ title: "Evidence categories without records", priority: "Information", measure: `${missing.join(", ")}: no records.`, reference: "Assessment evidence totals", action: "Check whether the assessment plan called for these categories." }] : []),
  ]
}

function Analytics({ data }: { data: Intelligence }) {
  const findings = insights(data)
  return <>
    <div className="intel-grid">
      <Chart title="Evidence distribution" values={evidenceMetrics(data)} /><Chart title="HTTP response categories" values={Object.entries(data.http_status)} />
      <Chart title="Reported port states" values={Object.entries(data.port_states)} /><Chart title="Reported directory responses" values={Object.entries(data.directory_status)} />
      <Chart title="Import quality" values={qualityMetrics(data)} /><ActivityChart data={data} />
    </div>
    <section className="intel-panel"><h2>Evidence quality insights</h2><p className="muted">These rules describe evidence coverage and quality.</p>
      {!findings.length ? <p>No rules were triggered by the available data.</p> : <ul className="intel-insights">{findings.map((item) => <li key={item.title}>
        <span className="intel-tag">{item.priority}</span><h3>{item.title}</h3><p>{item.measure}</p>
        <p>{item.action}</p><small>{item.reference} · Assessment {data.assessment_id}</small>
      </li>)}</ul>}
    </section>
  </>
}

function Timeline({ data }: { data: Intelligence }) {
  const [category, setCategory] = useState("")
  const [outcome, setOutcome] = useState("")
  const [from, setFrom] = useState("")
  const [to, setTo] = useState("")
  const reversedDates = Boolean(from && to && from > to)
  const categories = [...new Set(data.timeline.map((item) => item.category))].sort()
  const outcomes = [...new Set(data.timeline.flatMap((item) => item.outcome ? [item.outcome] : []))].sort()
  const entries = data.timeline.filter((item) => {
    const date = item.timestamp.slice(0, 10)
    return (!category || item.category === category) && (!outcome || item.outcome === outcome)
      && (!from || date >= from) && (!to || date <= to)
  }).sort((a, b) => b.timestamp.localeCompare(a.timestamp))
  return <section className="intel-panel"><h2>Assessment timeline</h2>
    <p className="muted">{data.timeline_limited ? "Newest recorded events first. Filters apply to the latest 100 events." : "Newest recorded events first."}</p>
    <div className="intel-controls"><label>Event category<select value={category} onChange={(event) => setCategory(event.target.value)}>
      <option value="">All categories</option>{categories.map((value) => <option key={value} value={value}>{label(value)}</option>)}
    </select></label><label>Event outcome<select value={outcome} onChange={(event) => setOutcome(event.target.value)}>
      <option value="">All outcomes</option>{outcomes.map((value) => <option key={value} value={value}>{label(value)}</option>)}
    </select></label><label>From date<input type="date" value={from} onChange={(event) => setFrom(event.target.value)} /></label>
    <label>To date<input type="date" value={to} aria-invalid={reversedDates} onChange={(event) => setTo(event.target.value)} /></label></div>
    {reversedDates ? <p className="chart-empty" role="alert">Choose an end date on or after the start date.</p>
      : <Events entries={entries} assessmentId={data.assessment_id} />}
  </section>
}

function Comparison({ left, assessment, assessments, refreshVersion }: { left: Intelligence; assessment: AssessmentSummary; assessments: AssessmentSummary[]; refreshVersion: number }) {
  const [retry, setRetry] = useState(0)
  const onRetry = () => setRetry((value) => value + 1)
  const [id, setId] = useState("")
  const choice = assessments.find((item) => item.assessment_id === id && id !== left.assessment_id)
  const load = useCallback((signal: AbortSignal) => loadIntelligence(choice!, signal), [choice])
  const comparison = useReadOnlyQuery(load, Boolean(choice), refreshVersion + retry)
  const loadSamples = useCallback(async (signal: AbortSignal) => {
    const sample = (selected: AssessmentSummary) => Promise.all(evidenceKinds.map((kind) =>
      loadIntelligenceEvidence(selected, { kind, page: 1, page_size: 50 }, signal)))
    return Promise.all([sample(assessment), sample(choice!)])
  }, [assessment, choice])
  const samples = useReadOnlyQuery(loadSamples, Boolean(choice), refreshVersion + retry)
  const right = comparison.status === "ready" ? comparison.data : undefined
  const leftCounts = [...evidenceMetrics(left), ...qualityMetrics(left)]
  const rightCounts = right ? [...evidenceMetrics(right), ...qualityMetrics(right)] : []
  function table(title: string, a: CountsForCompare, b: CountsForCompare) {
    const keys = [...new Set([...Object.keys(a), ...Object.keys(b)])]
    return <div className="intel-table-wrap"><table className="intel-table">
      <caption>{title}</caption><thead><tr><th>Metric</th><th>Selected assessment</th><th>Comparison</th><th>Difference</th></tr></thead>
      <tbody>{keys.map((key) => {
        const old = a[key]
        const next = b[key]
        const delta = old != null && next != null ? next - old : null
        return <tr key={key}><th scope="row">{label(key)}</th><td>{number(old)}</td><td>{number(next)}</td><td>{delta != null && delta > 0 ? "+" : ""}{number(delta)}</td></tr>
      })}</tbody>
    </table></div>
  }
  return <section className="intel-panel"><h2>Compare recorded assessments</h2>
    <p className="muted">Count differences describe the stored evidence. Missing observations do not establish removal.</p>
    <div className="intel-controls"><label>Comparison assessment<select value={choice?.assessment_id ?? ""} onChange={(event) => setId(event.target.value)}>
      <option value="">Select an assessment</option>{assessments.filter((item) => item.assessment_id !== left.assessment_id).map((item) => <option key={item.assessment_id} value={item.assessment_id}>{item.assessment_id} · rev {item.revision}</option>)}
    </select></label></div>
    {comparison.status === "loading" && <LoadingSkeleton label="Loading comparison assessment…" />}
    {comparison.status === "error" && <ErrorState title="Could not load comparison" description={comparison.message} onRetry={onRetry} actionLabel="Retry" />}
    {right && <>
      <DetailFields fields={[["Selected", `${left.assessment_id} · rev ${left.revision}`], ["Comparison", `${right.assessment_id} · rev ${right.revision}`],
        ["Selected latest activity", when(left.latest_activity)], ["Comparison latest activity", when(right.latest_activity)]]} />
      {table("Evidence and import quality", Object.fromEntries(leftCounts), Object.fromEntries(rightCounts))}
      {table("HTTP response categories", left.http_status, right.http_status)}
      {table("Reported port states", left.port_states, right.port_states)}
      {samples.status === "loading" && <LoadingSkeleton label="Loading bounded evidence samples…" />}
      {samples.status === "error" && <ErrorState title="Could not compare evidence samples" description={samples.message} onRetry={onRetry} actionLabel="Retry" />}
      {samples.status === "ready" && <SampleComparison left={samples.data[0]} right={samples.data[1]} />}
    </>}
  </section>
}

type CountsForCompare = Record<string, Count>

const differenceLabels = {
  changed: "Reported states differ", unchanged: "Same reported states",
  left: "Only in selected sample", right: "Only in comparison sample",
} as const

function comparisonKey(row: IntelligenceEvidence) {
  if (!row.hostname) return null
  if (row.kind === "hostname") return [row.kind, row.hostname]
  if (row.kind === "port") return row.port ? [row.kind, row.hostname, row.port] : null
  if (row.kind === "http") return row.origin ? [row.kind, row.origin] : null
  return row.origin && row.normalized && row.normalized.startsWith("/") ? [row.kind, row.origin, row.normalized] : null
}

function sampledFacts(pages: EvidencePage[]) {
  const result = new Map<string, { label: string; facts: Set<string> }>()
  for (const page of pages) for (const row of page.items) {
    const key = comparisonKey(row)
    if (!key) continue
    const identity = JSON.stringify(key)
    const group = result.get(identity) ?? { label: key.join(" · "), facts: new Set<string>() }
    group.facts.add([row.status, row.state].filter((value) => value != null).join(" · ") || "Unspecified")
    result.set(identity, group)
  }
  return result
}

function SampleComparison({ left, right }: { left: EvidencePage[]; right: EvidencePage[] }) {
  const [filter, setFilter] = useState<keyof typeof differenceLabels | "">("")
  const a = sampledFacts(left)
  const b = sampledFacts(right)
  const keys = [...new Set([...a.keys(), ...b.keys()])].sort()
  const rows = keys.map((key) => {
    const first = a.get(key)
    const second = b.get(key)
    const firstFacts = [...first?.facts ?? []].sort().join(", ")
    const secondFacts = [...second?.facts ?? []].sort().join(", ")
    const state = !first ? "right" : !second ? "left" : firstFacts === secondFacts ? "unchanged" : "changed"
    return { key, name: first?.label ?? second?.label, firstFacts, secondFacts, state } as const
  })
  return <>
    <h3>Sampled observation differences</h3>
    <p className="muted">Up to 50 recent observations per evidence type, per assessment. Comparisons match recorded hostnames, origins, ports, or visible paths and compare reported status and state.</p>
    {[...left, ...right].some((page) => page.total > page.items.length) && <p className="muted">Sample limit reached. Older records may change these differences.</p>}
    <Metrics data={Object.entries(differenceLabels).map(([key, value]) => [value, rows.filter((row) => row.state === key).length] as const)} />
    <div className="intel-controls"><label>Sample difference<select value={filter} onChange={(event) => setFilter(event.target.value as typeof filter)}>
      <option value="">All differences</option>{Object.entries(differenceLabels).map(([key, value]) => <option key={key} value={key}>{value}</option>)}
    </select></label></div>
    {rows.some((row) => !filter || filter === row.state) ? <div className="intel-table-wrap"><table className="intel-table">
      <thead><tr><th>Recorded entity</th><th>Selected assessment</th><th>Comparison</th><th>Difference</th></tr></thead>
      <tbody>{rows.filter((row) => !filter || filter === row.state).map((row) => <tr key={row.key}>
        <th scope="row">{row.name}</th><td>{row.firstFacts || "—"}</td><td>{row.secondFacts || "—"}</td><td>{differenceLabels[row.state]}</td>
      </tr>)}</tbody>
    </table></div> : <p className="muted">No sampled observations match this view.</p>}
  </>
}

export function IntelligencePage({ assessment, assessments, refreshVersion, view }: Props & { view: View; assessments: AssessmentSummary[] }) {
  const [retry, setRetry] = useState(0)
  const load = useCallback((signal: AbortSignal) => loadIntelligence(assessment, signal), [assessment])
  const query = useReadOnlyQuery(load, true, refreshVersion + retry)
  const onRetry = () => setRetry((value) => value + 1)
  if (query.status === "error") return <ErrorState title="Could not load intelligence" description={query.message} onRetry={onRetry} actionLabel="Retry" />
  if (query.status !== "ready") return <LoadingSkeleton label="Loading local assessment intelligence…" />
  const data = query.data
  return <div className="intelligence">
    {view === "overview" && <Overview data={data} />}
    {view === "workflow" && <Workflow data={data} />}
    {view === "analytics" && <Analytics data={data} />}
    {view === "timeline" && <Timeline data={data} />}
    {view === "comparison" && <Comparison key={data.assessment_id} left={data} assessment={assessment}
      assessments={assessments} refreshVersion={refreshVersion + retry} />}
  </div>
}

export function HealthPage({ refreshVersion }: { refreshVersion: number }) {
  const [retry, setRetry] = useState(0)
  const query = useReadOnlyQuery(loadSystemHealth, true, refreshVersion + retry)
  if (query.status === "error") return <ErrorState title="Could not load system health" description={query.message} onRetry={() => setRetry((value) => value + 1)} actionLabel="Retry" />
  if (query.status !== "ready") return <LoadingSkeleton label="Loading local system health…" />
  const data = query.data
  return <div className="intelligence">
    <section className="intel-banner"><div><span className="intel-tag"><Database size={15} aria-hidden /> Read-only SQLite</span>
      <h2>System and database health</h2><p>Local API connectivity and database compatibility.</p>
    </div><div className="intel-latest"><Layers3 size={19} aria-hidden /><span>API version</span><strong>{data.api_version}</strong></div></section>
    <section className="intel-panel"><h2>Local installation</h2><DetailFields fields={[
      ["API status", label(data.status)], ["SQLite schema version", number(data.schema_version)],
      ["Database size", data.size_bytes == null ? "Unavailable" : `${number(data.size_bytes)} bytes`],
      ["Frontend build", version], ["Database integrity", data.integrity ?? "Unavailable · verify with the CLI"],
      ["Recent verification", "Unavailable"], ["Backup history", "Unavailable"],
    ]} /><p className="intel-note"><Info size={16} aria-hidden /> Database maintenance is available through the CLI.</p></section>
    {data.counts.assessments === null ? <EmptyState title="Database counts unavailable" description="Connect a compatible local assessment database to view record counts." />
      : <Metrics data={[[ "Assessments", data.counts.assessments], ...Object.entries(evidenceLabels).map(([key, name]) => [name, data.counts[key as keyof typeof evidenceLabels]] as const), ["Import batches", data.counts.batches]]} />}
  </div>
}
