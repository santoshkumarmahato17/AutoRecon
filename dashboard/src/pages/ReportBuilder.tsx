import { useCallback, useEffect, useState } from "react"
import type { FormEvent } from "react"
import { invalidDateRange, millisecondsPerDay } from "../components/DateRangeFilter"
import { DetailFields } from "../components/DetailDrawer"
import { ErrorState } from "../components/ErrorState"
import { LoadingSkeleton } from "../components/LoadingSkeleton"
import { Pagination } from "../components/Pagination"
import { useReadOnlyQuery } from "../hooks/useReadOnlyQuery"
import type { AssessmentSummary } from "../services/contracts"
import { recordReportOutcome } from "../services/monitoring"
import { addReportHistory, downloadReportFile, loadReportArtifact, loadReportPreview, reportFormats, reportHistory, reportManifestDigest, reportSections, reportTypes, verifyReportFile } from "../services/reports"
import type { ReportFormat, ReportHistoryEntry, ReportOptions, ReportPreview, ReportSection, ReportType } from "../services/reports"
import { Chart } from "./IntelligenceCharts"
import "./intelligence.css"
import "./reportBuilder.css"

const sectionsForType: Record<ReportType, ReportSection[]> = {
  executive: ["overview", "scope", "analytics", "quality", "insights"],
  technical: ["overview", "scope", "evidence", "assets", "relationships", "provenance", "audit", "analytics", "trends", "quality", "insights"],
  inventory: ["overview", "evidence", "provenance"],
  comparison: ["overview", "scope", "comparison", "quality"],
  quality: ["overview", "quality", "insights", "provenance"],
}
const requiredSection: Partial<Record<ReportType, ReportSection>> = { inventory: "evidence", comparison: "comparison", quality: "quality" }
const defaults: ReportOptions = { type: "technical", start: "", end: "", sections: sectionsForType.technical,
  charts: true, details: true, comparison: "", page: 1 }
const lastReportDay = "9999-12-30"
const firstReportDay = "0001-01-01"
// The API expands a single date to an inclusive 90-day window.
const singleDateSpan = 89 * millisecondsPerDay
const display = (value: unknown) => value == null ? "Unavailable" : typeof value === "object" ? JSON.stringify(value) : String(value)
const humanize = (label: string) => label.replaceAll("_", " ")

function Preview({ report, onPage }: { report: ReportPreview; onPage: (page: number) => void }) {
  const { metadata, options } = report
  return <article className="intel-panel report-preview" aria-label="Report preview">
    <h2>Report preview</h2>
    <h3>{report.title}</h3>
    <DetailFields fields={[
      ["Report ID", metadata.id], ["Report version", metadata.version], ["Generated", metadata.generatedAt], ["AutoRecon version", metadata.softwareVersion],
      ["Assessment ID", metadata.assessmentId], ["Assessment status", report.state], ["Approved scope", report.scopeId], ["Scope revision", metadata.scopeRevision],
      ["Reporting period (UTC)", report.start || report.end ? `${report.start ?? "Earliest"} – ${report.end ?? "Latest"}` : "All retained dates"],
      ["Snapshot SHA-256", metadata.hash], ["Recorded sources", report.sources.length ? report.sources.join(", ") : "Unavailable"],
    ]} />
    {options.comparison && <DetailFields fields={[["Comparison assessment", options.comparison],
      ["Comparison scope", report.comparisonScopeId ?? "Unavailable"], ["Comparison scope revision", report.comparisonRevision ?? "Unavailable"]]} />}
    {options.charts && <Chart title="Evidence distribution" values={report.counts} />}
    <section><h4>Limitations</h4>{report.limitations.length ? <ul>{report.limitations.map((item) => <li key={item}>{item}</li>)}</ul>
      : <p className="muted">No additional limitations were recorded for this snapshot.</p>}</section>
    {report.sections.map(({ key, title, rows }) => <details className="report-section" key={key} open={key === "overview" || key === "evidence"}>
      <summary>{title} ({rows.length})</summary>
      {!rows.length ? <p className="muted">No retained records in this section.</p> : rows.map((row, index) => <dl className="report-record" key={index}>
        {Object.entries(row).map(([field, value]) => <div key={field}><dt>{humanize(field)}</dt><dd>{display(value)}</dd></div>)}
      </dl>)}
    </details>)}
    {options.type === "inventory" && options.sections.includes("evidence") && <Pagination page={options.page}
      size={report.size} total={report.total} maxPage={10000} onChange={onPage} label="Evidence report pagination" />}
  </article>
}

function History({ entries }: { entries: ReportHistoryEntry[] }) {
  return <section className="intel-panel"><h2>Report history</h2>
    <p className="muted">This browser tab keeps metadata for the last 12 generated exports. Download the report and its manifest to retain them.</p>
    {!entries.length ? <p>No exports generated for this assessment in this session.</p> : <div className="intel-table-wrap">
      <table className="intel-table" aria-label="Generated reports"><thead><tr><th scope="col">Type</th><th scope="col">Format</th>
        <th scope="col">Generated UTC</th><th scope="col">Scope revision</th><th scope="col">Snapshot</th></tr></thead>
        <tbody>{entries.map((entry) => <tr key={`${entry.id}:${entry.format}`}><td>{reportTypes[entry.type]}</td><td>{reportFormats[entry.format]}</td>
          <td>{entry.generatedAt}</td><td>{entry.scopeRevision}</td><td><code title={entry.snapshot}>{entry.snapshot.slice(0, 12)}</code></td></tr>)}</tbody>
      </table>
    </div>}
  </section>
}

function Verification({ entries, assessment }: { entries: ReportHistoryEntry[]; assessment: AssessmentSummary }) {
  const [chosen, setChosen] = useState("")
  const [file, setFile] = useState<File>()
  const [manifest, setManifest] = useState<File>()
  const [result, setResult] = useState<{ good: boolean; message: string }>()
  const [checking, setChecking] = useState(false)
  const selected = entries.find((entry) => `${entry.id}:${entry.format}` === chosen)

  async function verify(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!file || (!selected && !manifest)) return
    setChecking(true)
    setResult(undefined)
    let hash = selected?.hash
    try {
      if (manifest) hash = await reportManifestDigest(manifest, assessment)
    } catch {
      recordReportOutcome(assessment, "verification_failed")
      setResult({ good: false, message: "The manifest is invalid or its assessment and scope revision differ from the current selection." })
      setChecking(false)
      return
    }
    try {
      const match = await verifyReportFile(file, hash!)
      if (!match) recordReportOutcome(assessment, "integrity_mismatch")
      setResult({ good: match, message: match ? "Report checksum matches." : "Report checksum differs from the saved artifact digest." })
    } catch {
      recordReportOutcome(assessment, "verification_failed")
      setResult({ good: false, message: "Could not verify this file in the browser. Use an artifact within the supported size limit." })
    } finally { setChecking(false) }
  }

  return <section className="intel-panel"><h2>Report verification</h2>
    <p>Verify a report against the SHA-256 digest saved in this tab or in a downloaded manifest. Files stay on this device.</p>
    <form className="intel-controls" onSubmit={verify}>
      {entries.length > 0 && <label>Generated report<select value={chosen} disabled={checking || Boolean(manifest)} onChange={(event) => { setChosen(event.target.value); setResult(undefined) }}>
        <option value="">Choose an export</option>
        {entries.map((entry) => <option key={`${entry.id}:${entry.format}`} value={`${entry.id}:${entry.format}`}>
          {reportTypes[entry.type]} · {reportFormats[entry.format]} · {entry.generatedAt}
        </option>)}
      </select></label>}
      <label>Saved manifest (optional)<input type="file" accept=".json,application/json" disabled={checking} onChange={(event) => { setManifest(event.target.files?.[0]); setResult(undefined) }} /></label>
      <label>Local report file<input type="file" disabled={checking} onChange={(event) => { setFile(event.target.files?.[0]); setResult(undefined) }} /></label>
      <button type="submit" className="control-button" disabled={!file || (!selected && !manifest) || checking}>{checking ? "Verifying report…" : "Verify report"}</button>
    </form>
    {result && <p role={result.good ? "status" : "alert"}>{result.message}</p>}
  </section>
}

export function ReportBuilder({ assessment, assessments, refreshVersion }: {
  assessment: AssessmentSummary; assessments: AssessmentSummary[]; refreshVersion: number;
}) {
  const [draft, setDraft] = useState(defaults)
  const [requested, setRequested] = useState<ReportOptions>()
  const [issue, setIssue] = useState("")
  const [retry, setRetry] = useState(0)
  const [format, setFormat] = useState<ReportFormat>("json")
  const [exportRequest, setExportRequest] = useState<{ options: ReportOptions; format: ReportFormat; hash: string }>()
  const [history, setHistory] = useState(reportHistory)
  const visibleHistory = history.filter((entry) => entry.assessmentId === assessment.assessment_id && entry.scopeRevision === assessment.revision)
  const others = assessments.filter((candidate) => candidate.assessment_id !== assessment.assessment_id)

  const loadPreview = useCallback((signal: AbortSignal) => loadReportPreview(assessment, requested!, signal), [assessment, requested])
  const preview = useReadOnlyQuery(loadPreview, Boolean(requested), refreshVersion + retry)
  const loadArtifact = useCallback((signal: AbortSignal) => {
    const { options, format: selectedFormat, hash } = exportRequest!
    return loadReportArtifact(assessment, options, selectedFormat, hash, signal)
  }, [assessment, exportRequest])
  const artifact = useReadOnlyQuery(loadArtifact, Boolean(exportRequest) && preview.status === "ready" &&
    exportRequest?.hash === preview.data.metadata.hash, refreshVersion)
  const generated = artifact.status === "ready" ? artifact.data : undefined
  useEffect(() => {
    if (generated) setHistory((previous) => addReportHistory(generated, previous))
  }, [generated])
  const exportFailed = artifact.status === "error"
  useEffect(() => {
    if (exportFailed) recordReportOutcome(assessment, "generation_failed")
  }, [assessment, exportFailed])

  function update(options: Partial<ReportOptions>) {
    setDraft((previous) => ({ ...previous, ...options, page: 1 }))
    setRequested(undefined)
    setExportRequest(undefined)
    setIssue("")
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (invalidDateRange(draft.start, draft.end)) {
      setIssue("Choose a chronological UTC date range of up to 366 calendar dates.")
      return
    }
    if (draft.start && !draft.end && Date.parse(draft.start) + singleDateSpan > Date.parse(lastReportDay)) {
      setIssue("Choose an earlier start date or enter an end date for the report.")
      return
    }
    if (draft.end && !draft.start && Date.parse(draft.end) - singleDateSpan < Date.parse(firstReportDay)) {
      setIssue("Choose a later end date or enter a start date for the report.")
      return
    }
    if (draft.sections.length === 0) { setIssue("Choose at least one report section."); return }
    if ((draft.type === "comparison" || draft.sections.includes("comparison")) && !draft.comparison) {
      setIssue("Choose a second assessment for historical comparison.")
      return
    }
    setIssue("")
    setExportRequest(undefined)
    setRequested({ ...draft })
  }

  function refreshPreview() {
    setExportRequest(undefined)
    setRetry((latest) => latest + 1)
  }

  return <div className="intelligence report-builder">
    <section className="intel-panel"><h2>Report builder</h2>
      <p>Build a report from the selected assessment and its pinned scope revision.</p>
      <form onSubmit={submit} className="report-options">
        <div className="intel-controls">
          <label>Report type<select value={draft.type} onChange={(event) => {
            const type = event.target.value as ReportType
            update({ type, sections: sectionsForType[type], comparison: "" })
          }}>
            {Object.entries(reportTypes).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
          </select></label>
          <label>From date (UTC)<input type="date" min={firstReportDay} max={lastReportDay} value={draft.start} onChange={(event) => update({ start: event.target.value })} /></label>
          <label>To date (UTC)<input type="date" min={firstReportDay} max={lastReportDay} value={draft.end} onChange={(event) => update({ end: event.target.value })} /></label>
          <label>Comparison assessment<select value={draft.comparison} onChange={(event) => {
            const comparison = event.target.value
            const selected = draft.sections.filter((name) => name !== "comparison")
            const sections: ReportSection[] = comparison || draft.type === "comparison" ? [...selected, "comparison"] : selected
            update({ comparison, sections })
          }}>
            <option value="">No comparison selected</option>
            {others.map((candidate) => <option value={candidate.assessment_id} key={candidate.assessment_id}>
              {candidate.assessment_id} · rev {candidate.revision}
            </option>)}
          </select></label>
        </div>
        <fieldset><legend>Report sections</legend><div className="report-checks">
          {Object.entries(reportSections).map(([key, label]) => {
            const section = key as ReportSection
            return <label key={key}><input type="checkbox" checked={draft.sections.includes(section)}
              disabled={requiredSection[draft.type] === section || (section === "comparison" && !draft.comparison)}
              onChange={(event) => {
                const sections = event.target.checked ? [...draft.sections, section] : draft.sections.filter((item) => item !== section)
                update({ sections, ...(section === "comparison" && !event.target.checked ? { comparison: "" } : {}) })
              }} />{label}</label>
          })}
        </div></fieldset>
        <div className="report-checks"><label><input type="checkbox" checked={draft.charts} onChange={(event) => update({ charts: event.target.checked })} />Include charts</label>
          <label><input type="checkbox" checked={draft.details} onChange={(event) => update({ details: event.target.checked })} />Include evidence details</label></div>
        <button type="submit" className="control-button">Preview report</button>
      </form>
      {issue && <p role="alert">{issue}</p>}
    </section>
    {preview.status === "loading" && <LoadingSkeleton label="Collecting report preview…" />}
    {preview.status === "error" && <ErrorState title="Could not preview report" description={preview.message} onRetry={refreshPreview} actionLabel="Retry preview" />}
    {preview.status === "ready" && <>
      <Preview report={preview.data} onPage={(page) => { setExportRequest(undefined); setRequested({ ...preview.data.options, page }) }} />
      <section className="intel-panel"><h2>Report export</h2>
        <div className="intel-controls"><label>Export format<select value={format} onChange={(event) => {
          setFormat(event.target.value as ReportFormat); setExportRequest(undefined)
        }}>
          {Object.entries(reportFormats).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
        </select></label>
          <button type="button" className="control-button" disabled={artifact.status === "loading"}
            onClick={() => setExportRequest({ options: preview.data.options, format, hash: preview.data.metadata.hash })}>Generate export</button>
        </div>
        {artifact.status === "loading" && <LoadingSkeleton label="Generating report export…" />}
        {artifact.status === "error" && <ErrorState title="Could not export report"
          description={`${artifact.message} Refresh the preview if the stored evidence changed.`} onRetry={refreshPreview} actionLabel="Refresh preview" />}
        {generated && <><p role="status">{reportFormats[generated.format]} report ready to download.</p>
          <div className="intel-controls">
            <button type="button" className="control-button" onClick={() => downloadReportFile(generated.blob, generated.filename)}>Download report</button>
            <button type="button" className="control-button" onClick={() => downloadReportFile(generated.manifest, "manifest.json")}>Download manifest</button>
          </div></>}
      </section>
    </>}
    <History entries={visibleHistory} />
    <Verification entries={visibleHistory} assessment={assessment} />
  </div>
}
