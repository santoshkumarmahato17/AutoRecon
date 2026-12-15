import { useCallback, useState } from "react"
import { ErrorState } from "../components/ErrorState"
import { LoadingSkeleton } from "../components/LoadingSkeleton"
import { useReadOnlyQuery } from "../hooks/useReadOnlyQuery"
import { comparisonStatuses, loadHistoricalComparison } from "../services/advancedIntelligence"
import type { DateFilters } from "../services/advancedIntelligence"
import type { AssessmentSummary } from "../services/contracts"
import { Metrics } from "./IntelligenceCharts"

const compatibility = {
  same_revision: "Same pinned scope revision.",
  equivalent_rules: "Equivalent scope rules across pinned revisions.",
  different_rules: "Pinned scope rules differ. Coverage differences may reflect changes in authorized scope.",
  unavailable: "Scope compatibility is unavailable. Evidence coverage may differ.",
}

export function HistoricalChangesSummary({ assessment, assessments, filters: { start, end }, refreshVersion }: {
  assessment: AssessmentSummary; assessments: AssessmentSummary[]; filters: DateFilters; refreshVersion: number;
}) {
  const [comparisonId, setComparisonId] = useState("")
  const [retry, setRetry] = useState(0)
  const candidates = assessments.filter((candidate) => candidate.assessment_id !== assessment.assessment_id)
  const comparison = candidates.find((candidate) => candidate.assessment_id === comparisonId)
  const load = useCallback((signal: AbortSignal) => loadHistoricalComparison(assessment, comparison!, { start, end }, "observations", 1, signal),
    [assessment, comparison, start, end])
  const result = useReadOnlyQuery(load, Boolean(comparison), refreshVersion + retry)

  return <div>
    <h3>Historical changes</h3>
    {candidates.length ? <div className="intel-controls">
      <label>Historical comparison assessment<select value={comparison?.assessment_id ?? ""}
        onChange={(event) => setComparisonId(event.target.value)}>
        <option value="">Select an assessment</option>
        {candidates.map((candidate) => <option value={candidate.assessment_id} key={candidate.assessment_id}>
          {candidate.assessment_id} · rev {candidate.revision}
        </option>)}
      </select></label>
    </div> : <p className="muted">A second assessment is needed for comparison.</p>}
    {result.status === "loading" && <LoadingSkeleton label="Loading historical changes…" />}
    {result.status === "error" && <ErrorState title="Could not load historical changes" description={result.message}
      onRetry={() => setRetry((value) => value + 1)} actionLabel="Retry" />}
    {result.status === "ready" && comparison && <>
      <p className="muted">Observation comparison · revisions {assessment.revision} and {comparison.revision}.</p>
      <p className="muted">{compatibility[result.data.compatibility]}</p>
      {(result.data.baseline.truncated || result.data.comparison.truncated) && <p className="analysis-notice">
        The comparison used a bounded evidence window. Presence outside the reviewed records is undetermined.
      </p>}
      <Metrics data={Object.entries(comparisonStatuses).map(([key, label]) => [label, result.data.statuses[key] ?? null])} />
    </>}
  </div>
}
