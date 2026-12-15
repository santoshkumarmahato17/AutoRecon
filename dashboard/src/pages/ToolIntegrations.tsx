import { useState } from "react"
import { Link } from "react-router-dom"
import { ErrorState } from "../components/ErrorState"
import { LoadingSkeleton } from "../components/LoadingSkeleton"
import { StatusBadge } from "../components/StatusBadge"
import { useReadOnlyQuery } from "../hooks/useReadOnlyQuery"
import { dashboardClient } from "../services/client"
import "./intelligence.css"

const ids = ["nmap", "subfinder", "httpx"] as const
type Adapter = { id: typeof ids[number]; name: string; input_format: string; candidate_found: boolean }

function decode(value: unknown): Adapter[] {
  if (!Array.isArray(value) || value.length !== ids.length) throw new TypeError("Invalid tool status")
  return ids.map((id) => {
    const row = value.find((entry) => entry?.id === id)
    if (!row || typeof row.name !== "string" || row.name.length > 60 ||
      typeof row.input_format !== "string" || row.input_format.length > 100 ||
      typeof row.candidate_found !== "boolean") throw new TypeError("Invalid tool status")
    return { id, name: row.name, input_format: row.input_format, candidate_found: row.candidate_found }
  })
}

const load = (signal: AbortSignal) => dashboardClient.toolIntegrations(decode, signal)

export function ToolIntegrations({ refreshVersion, search }: { refreshVersion: number; search: string }) {
  const [retries, setRetries] = useState(0)
  const result = useReadOnlyQuery(load, true, refreshVersion + retries)
  return <div className="intelligence"><section className="intel-panel">
    <h2>Offline evidence adapters</h2>
    <p>Normalize previously captured files through the CLI. A local PATH candidate does not verify its version or identity.</p>
    {result.status === "loading" && <LoadingSkeleton label="Checking local adapter status" />}
    {result.status === "error" && <ErrorState title="Could not load tool status" description={result.message}
      actionLabel="Retry" onRetry={() => setRetries((value) => value + 1)} />}
    {result.status === "ready" && <div className="intel-table-wrap"><table className="intel-table">
      <caption>Supported offline adapters</caption>
      <thead><tr><th scope="col">Tool</th><th scope="col">Captured format</th><th scope="col">Local PATH</th></tr></thead>
      <tbody>{result.data.map((row) => <tr key={row.id}>
        <th scope="row">{row.name}</th><td>{row.input_format}</td>
        <td><StatusBadge label={row.candidate_found ? "Candidate found" : "Candidate unavailable"} /></td>
      </tr>)}</tbody>
    </table></div>}
    <Link to={{ pathname: "/notifications", search }}>View evidence operation history</Link>
  </section></div>
}
