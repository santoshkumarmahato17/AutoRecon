import { useCallback, useState } from "react"
import type { FormEvent } from "react"
import { Link } from "react-router-dom"
import { DetailDrawer, DetailFields } from "../components/DetailDrawer"
import { ErrorState } from "../components/ErrorState"
import { LoadingSkeleton } from "../components/LoadingSkeleton"
import { Pagination } from "../components/Pagination"
import { useReadOnlyQuery } from "../hooks/useReadOnlyQuery"
import { comparisonCategories, comparisonPageSize, comparisonStatuses, loadHistoricalComparison } from "../services/advancedIntelligence"
import type { ComparisonCategory, DateFilters, HistoricalComparisonReport } from "../services/advancedIntelligence"
import { evidenceLocation } from "../services/assets"
import type { AssessmentSummary } from "../services/contracts"
import type { IntelligenceEvidence } from "../services/intelligenceEvidence"
import { invalidDateRange } from "../components/DateRangeFilter"
import { DateInputs, dateRange } from "./AdvancedAnalytics"
import { Metrics, countLabel } from "./IntelligenceCharts"
import "./advancedIntelligence.css"

const scopeMessage = {
  same_revision: "Both assessments use the same pinned scope revision.",
  equivalent_rules: "Pinned revisions differ and the recorded scope rules are equivalent.",
  different_rules: "The pinned scope rules differ. Coverage can differ because the authorized targets changed.",
  unavailable: "Equivalent scope coverage could not be established from the retained records.",
}
const countNames: Record<string, string> = {
  assets: "Asset inventory", hostnames: "Hostnames", http: "HTTP observations", ports: "Port observations",
  directories: "Directory observations", batches: "Import batches",
}
type Side = HistoricalComparisonReport["baseline"]
type Difference = HistoricalComparisonReport["items"][number]

function CountComparison({ title, baseline, comparison }: {
  title: string; baseline: Record<string, number | null>; comparison: Record<string, number | null>;
}) {
  const names = [...new Set([...Object.keys(baseline), ...Object.keys(comparison)])]
  return <div className="intel-table-wrap"><table className="intel-table">
    <caption>{title}</caption><thead><tr><th scope="col">Metric</th><th scope="col">Baseline</th><th scope="col">Comparison</th></tr></thead>
    <tbody>{names.map((key) => <tr key={key}>
      <th scope="row">{countNames[key] ?? key.replaceAll("_", " ")}</th>
      <td>{countLabel(baseline[key])}</td><td>{countLabel(comparison[key])}</td>
    </tr>)}</tbody>
  </table></div>
}

function SideSummary({ title, assessment, side }: { title: string; assessment: AssessmentSummary; side: Side }) {
  return <section className="intel-panel">
    <h2>{title}</h2>
    <DetailFields fields={[
      ["Assessment", assessment.assessment_id], ["Pinned scope revision", assessment.revision],
      ["Evidence reviewed", `${side.evidenceReviewed} of ${side.evidenceTotal}`],
      ["First recorded UTC", side.first ?? "Unavailable"], ["Latest recorded UTC", side.latest ?? "Unavailable"],
      ["Import provenance", side.batchProvenance ? "Recorded batch history available" : "Batch history unavailable"],
    ]} />
    <details><summary>Recent import batches</summary>
      {side.recentBatches.length ? <ul>{side.recentBatches.map((batch) => {
        const search = new URLSearchParams({ overviewAssessment: assessment.assessment_id, intelBatch: batch.id })
        return <li key={batch.id}><Link className="intel-batch" to={`/evidence?${search}`}>{batch.kind} import</Link> · <time dateTime={batch.date}>{batch.date}</time></li>
      })}</ul> : <p className="muted">No recorded batches match this window.</p>}
    </details>
  </section>
}

function EvidenceDetails({ title, row, assessment }: { title: string; row: IntelligenceEvidence | null; assessment: AssessmentSummary }) {
  return <section className="analysis-side-details"><h3>{title}</h3>
    {row ? <DetailFields fields={[
      ["Evidence", <Link to={evidenceLocation(assessment, row)} className="intel-batch">{row.id}</Link>],
      ["Reported value", row.normalized ?? row.hostname ?? "Unavailable"],
      ["HTTP response", row.status ?? "Unavailable"], ["Reported state", row.state ?? "Unavailable"],
      ["Source", row.source ?? "Unavailable"], ["Recorded UTC", row.timestamp ?? "Unavailable"],
    ]} /> : <p className="muted">No evidence example is available for this side.</p>}
  </section>
}

function HistoryResults({ report, assessment, comparison, page, onPage }: {
  report: HistoricalComparisonReport; assessment: AssessmentSummary; comparison: AssessmentSummary;
  page: number; onPage: (page: number) => void;
}) {
  const [selected, setSelected] = useState<Difference>()
  const leftSources = Object.fromEntries(report.baseline.sources.map(({ source, count }) => [source, count]))
  const rightSources = Object.fromEntries(report.comparison.sources.map(({ source, count }) => [source, count]))
  return <>
    <section className="intel-panel">
      <h2>Scope compatibility</h2>
      <p className={report.compatibility === "different_rules" || report.compatibility === "unavailable" ? "analysis-notice" : "muted"}>
        {scopeMessage[report.compatibility]}
      </p>
      {(report.baseline.truncated || report.comparison.truncated) && <p className="analysis-notice">The record comparison uses bounded evidence windows. Presence outside a reviewed window is undetermined.</p>}
      <p className="muted">Differences describe the retained evidence for each assessment.</p>
    </section>
    <div className="intel-grid">
      <SideSummary title="Baseline assessment" assessment={assessment} side={report.baseline} />
      <SideSummary title="Comparison dataset" assessment={comparison} side={report.comparison} />
    </div>
    <section className="intel-panel">
      <h2>Recorded totals and provenance</h2>
      <CountComparison title="Asset and observation totals" baseline={report.baseline.counts} comparison={report.comparison.counts} />
      <CountComparison title="Import validation outcomes" baseline={report.baseline.quality} comparison={report.comparison.quality} />
      {(report.baseline.sourcesLimited || report.comparison.sourcesLimited) && <p className="muted">Source counts show the leading recorded sources for each dataset.</p>}
      <CountComparison title="Observations by source" baseline={leftSources} comparison={rightSources} />
    </section>
    <section className="intel-panel">
      <h2>Recorded differences</h2>
      <Metrics data={Object.entries(comparisonStatuses).map(([key, label]) => [label, report.statuses[key] ?? null])} />
      {report.items.length ? <div className="intel-table-wrap"><table className="intel-table">
        <caption>Historical evidence differences</caption>
        <thead><tr>{["Recorded entity", "Category", "Difference", "Baseline UTC", "Comparison UTC"].map((label) => <th key={label} scope="col">{label}</th>)}</tr></thead>
        <tbody>{report.items.map((item) => <tr key={item.id}>
          <th scope="row"><button type="button" className="intel-batch analysis-record" onClick={() => setSelected(item)}>{item.label}</button></th>
          <td>{item.kind.replaceAll("_", " ")}</td><td>{comparisonStatuses[item.status]}</td>
          <td>{item.baseline?.timestamp ?? "Unavailable"}</td><td>{item.comparison?.timestamp ?? "Unavailable"}</td>
        </tr>)}</tbody>
      </table></div> : <p className="muted">No recorded entries match this selection.</p>}
      {report.total > 0 && <Pagination page={page} size={comparisonPageSize} total={report.total} onChange={onPage}
        maxPage={10_000} label="Historical evidence pagination" />}
    </section>
    {selected && <DetailDrawer title={selected.label} subtitle={comparisonStatuses[selected.status]} onClose={() => setSelected(undefined)}>
      <EvidenceDetails title="Baseline evidence" assessment={assessment} row={selected.baseline} />
      <EvidenceDetails title="Comparison evidence" assessment={comparison} row={selected.comparison} />
    </DetailDrawer>}
  </>
}

export function HistoricalComparison({ assessment, assessments, refreshVersion }: {
  assessment: AssessmentSummary; assessments: AssessmentSummary[]; refreshVersion: number;
}) {
  const [id, setId] = useState("")
  const [filters, setFilters] = useState<DateFilters>({ start: "", end: "" })
  const [category, setCategory] = useState<ComparisonCategory>("observations")
  const [page, setPage] = useState(1)
  const [retry, setRetry] = useState(0)
  const [error, setError] = useState("")
  const others = assessments.filter((item) => item.assessment_id !== assessment.assessment_id)
  const other = others.find((item) => item.assessment_id === id)
  const load = useCallback((signal: AbortSignal) => loadHistoricalComparison(assessment, other!, filters, category, page, signal),
    [assessment, other, filters, category, page])
  const result = useReadOnlyQuery(load, Boolean(other), refreshVersion + retry)

  function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    const dates = dateRange(form)
    if (invalidDateRange(dates.start, dates.end)) { setError("Choose a chronological UTC range of up to 366 days."); return }
    setError(""); setPage(1); setFilters(dates)
  }
  return <>
    <section className="intel-panel"><h2>Historical assessment comparison</h2>
      <form className="intel-controls analysis-form" onSubmit={apply}>
        <label>Comparison assessment<select value={id} onChange={(event) => { setId(event.target.value); setPage(1) }}>
          <option value="">Select an assessment</option>
          {others.map((item) => <option key={item.assessment_id} value={item.assessment_id}>{item.assessment_id} · rev {item.revision}</option>)}
        </select></label>
        <label>Difference category<select value={category} onChange={(event) => {
          setCategory(event.target.value as ComparisonCategory); setPage(1)
        }}>{Object.entries(comparisonCategories).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></label>
        <DateInputs start={filters.start} end={filters.end} />
        <button type="submit" className="control-button">Apply comparison filters</button>
      </form>
      {error && <p role="alert">{error}</p>}
      {!other && <p className="muted">{others.length ? "Select a second assessment to compare retained evidence." : "A second assessment is needed for comparison."}</p>}
    </section>
    {result.status === "loading" && <LoadingSkeleton label="Loading historical comparison…" />}
    {result.status === "error" && <ErrorState title="Could not load historical comparison" description={result.message}
      onRetry={() => setRetry((value) => value + 1)} actionLabel="Retry" />}
    {result.status === "ready" && other && <HistoryResults report={result.data} assessment={assessment} comparison={other}
      page={page} onPage={setPage} />}
  </>
}
