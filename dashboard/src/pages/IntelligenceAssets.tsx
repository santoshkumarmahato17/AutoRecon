import { useCallback, useState } from "react"
import type { FormEvent } from "react"
import { DetailDrawer, DetailFields } from "../components/DetailDrawer"
import { EmptyState } from "../components/EmptyState"
import { ErrorState } from "../components/ErrorState"
import { LoadingSkeleton } from "../components/LoadingSkeleton"
import { Pagination } from "../components/Pagination"
import { useReadOnlyQuery } from "../hooks/useReadOnlyQuery"
import {
  evidenceKinds, loadIntelligenceEvidence,
} from "../services/intelligenceEvidence"
import type {
  EvidenceFilters, IntelligenceEvidence,
} from "../services/intelligenceEvidence"
import type { AssessmentSummary } from "../services/contracts"
import "./intelligenceAssets.css"

type Props = { assessment: AssessmentSummary; refreshVersion: number }
const labels = { hostname: "Hostname", http: "HTTP", port: "Port", directory: "Directory" }
const missing = "—"
const pageSize = 20

function label(row: IntelligenceEvidence) {
  return row.normalized ?? row.hostname ?? row.original ?? "Value unavailable"
}

export function EvidenceExplorer({ assessment, refreshVersion, initialBatch, initialEvidence }: Props & { initialBatch?: string; initialEvidence?: EvidenceFilters }) {
  const [filters, setFilters] = useState<EvidenceFilters>({ batch: initialBatch, ...initialEvidence })
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState<IntelligenceEvidence>()
  const [validation, setValidation] = useState("accepted")
  const [retry, setRetry] = useState(0)
  const load = useCallback(
    (signal: AbortSignal) => loadIntelligenceEvidence(assessment, { ...filters, page, page_size: pageSize }, signal),
    [assessment, filters, page],
  )
  const rejected = validation === "rejected"
  const result = useReadOnlyQuery(load, !rejected, refreshVersion + retry)
  const [filterError, setFilterError] = useState("")

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const values = new FormData(event.currentTarget)
    const get = (key: string) => String(values.get(key) ?? "").trim() || undefined
    const start = get("start")
    const end = get("end")
    if (start && end && start > end) {
      setFilterError("Start date must be on or before end date.")
      return
    }
    setFilterError("")
    const kind = evidenceKinds.find((value) => value === get("kind"))
    setFilters({
      kind, q: get("q"), source: get("source"), batch: get("batch"), start, end,
      status: get("status") ? Number(get("status")) : undefined, state: get("state"),
    })
    setValidation(get("validation") ?? "accepted")
    setPage(1)
    setSelected(undefined)
  }

  return <div className="intel-assets">
    <div className="intel-assets-heading">
      <h1>Evidence explorer</h1>
      <p>Review supplied observations and their import provenance for the selected assessment.</p>
    </div>
    <form className="intel-assets-filters" onSubmit={submit}>
      <label>Evidence type<select name="kind" defaultValue={initialEvidence?.kind}><option value="">All types</option>
        {evidenceKinds.map((kind) => <option key={kind} value={kind}>{labels[kind]}</option>)}
      </select></label>
      <label>Hostname<input name="q" type="search" maxLength={253} defaultValue={initialEvidence?.q} /></label>
      <label>HTTP status<input name="status" type="number" min={100} max={599} /></label>
      <label>Port state<select name="state"><option value="">Any state</option>
        {["open", "closed", "filtered", "unknown"].map((state) => <option key={state}>{state}</option>)}
      </select></label>
      <label>Source<input name="source" maxLength={64} defaultValue={initialEvidence?.source} /></label>
      <label>Import batch<input name="batch" maxLength={36} placeholder="Batch UUID" defaultValue={initialBatch}
        pattern="[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}" /></label>
      <label>Start date<input name="start" type="date" /></label>
      <label>End date<input name="end" type="date" /></label>
      <label>Validation status<select name="validation"><option value="accepted">Accepted</option>
        <option value="rejected">Rejected</option></select></label>
      <button className="intel-assets-button" type="submit">Apply filters</button>
    </form>
    {filterError && <p role="alert">{filterError}</p>}
    {rejected && <EmptyState title="Rejected evidence is recorded in Audit"
      description="The database retains redacted decisions for rejected records. Their raw values are unavailable in the explorer." />}
    {!rejected && result.status === "loading" && <LoadingSkeleton label="Loading evidence…" />}
    {!rejected && result.status === "error" && <ErrorState title="Could not load evidence"
      description={result.message} onRetry={() => setRetry(retry + 1)} actionLabel="Retry" />}
    {!rejected && result.status === "ready" && <>
      {result.data.total === 0 ? <EmptyState title="No matching records"
        description="Try a different filter or select another assessment." /> : <>
        <div className="intel-assets-table"><table aria-label="Evidence records"><thead><tr>
          <th scope="col">Record</th><th scope="col">Type</th><th scope="col">Source</th>
          <th scope="col">Reported status</th><th scope="col">Recorded at</th>
        </tr></thead><tbody>{result.data.items.map((row) => <tr key={`${row.kind}:${row.id}`}>
          <td><button className="intel-assets-link" type="button" onClick={() => setSelected(row)}>{label(row)}</button></td>
          <td>{labels[row.kind]}</td><td>{row.source ?? missing}</td>
          <td>{row.status ?? row.state ?? missing}</td><td>{row.timestamp ?? missing}</td>
        </tr>)}</tbody></table></div>
        <Pagination page={page} total={result.data.total} size={pageSize} onChange={(next) => {
          setPage(next); setSelected(undefined)
        }} />
      </>}
    </>}
    {filters.record && <p>Showing the linked evidence record. Apply filters to broaden the view.</p>}
    {selected && <DetailDrawer title={label(selected)} subtitle={`${labels[selected.kind]} observation`}
      onClose={() => setSelected(undefined)}>
      <DetailFields fields={[
        ["Observation ID", selected.id], ["Assessment ID", assessment.assessment_id],
        ["Scope revision", assessment.revision], ["Original value", selected.original ?? missing],
        ["Normalized value", selected.normalized ?? missing], ["Source", selected.source ?? missing],
        ["Import batch", selected.batch_id ?? missing], ["Recorded at", selected.timestamp ?? missing],
        ["Validation", "Accepted for import"], ["Reported status", selected.status ?? selected.state ?? missing],
      ]} />
    </DetailDrawer>}
  </div>
}
