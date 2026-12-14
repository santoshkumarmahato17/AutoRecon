import { useCallback, useRef, useState } from "react"
import type { FormEvent, PointerEvent } from "react"
import { DetailDrawer, DetailFields } from "../components/DetailDrawer"
import { EmptyState } from "../components/EmptyState"
import { ErrorState } from "../components/ErrorState"
import { LoadingSkeleton } from "../components/LoadingSkeleton"
import { Pagination } from "../components/Pagination"
import { useReadOnlyQuery } from "../hooks/useReadOnlyQuery"
import { assetTypes, evidenceLocation, loadAsset, loadAssetHistory, loadAssets, relationshipTypes } from "../services/assets"
import type { Asset, AssetFilters, AssetPage, Relationship } from "../services/assets"
import type { AssessmentSummary } from "../services/contracts"
import "./intelligenceAssets.css"

const columns = { domain: 0, hostname: 1, ip: 1, url: 2, port: 3, directory: 3 }
const statuses = { approved_scope: "Approved scope", accepted: "Accepted evidence" }
const missing = "Unavailable"
const pageSize = 40
type Point = { x: number; y: number }
type Gesture = { pointer: number; asset?: string; x: number; y: number; origin: Point; moved: boolean }
type Props = { assessment: AssessmentSummary; refreshVersion: number; assessments: AssessmentSummary[] }

export function AssetGraph({ assessment, refreshVersion, assessments }: Props) {
  const [filters, setFilters] = useState<AssetFilters>({})
  const [page, setPage] = useState(1)
  const [focus, setFocus] = useState<string>()
  const [selected, setSelected] = useState<string>()
  const [highlight, setHighlight] = useState<Relationship>()
  const [retry, setRetry] = useState(0)
  const [hideIsolated, setHideIsolated] = useState(false)
  const [form, setForm] = useState(0)
  const load = useCallback((signal: AbortSignal) => {
    const expanded = { ...filters }
    if (focus) {
      for (const key of ["q", "exact", "asset_type", "web_assets"]) delete expanded[key]
      expanded.related_to = focus
    }
    return loadAssets(assessment, expanded, page, signal)
  }, [assessment, filters, focus, page])
  const result = useReadOnlyQuery(load, true, refreshVersion + retry)
  const detail = useCallback((signal: AbortSignal) => loadAsset(assessment, selected!, filters, signal), [assessment, selected, filters])
  const asset = useReadOnlyQuery(detail, Boolean(selected), refreshVersion + retry)
  const current = result.status === "ready" ? result.data : undefined

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const values = new FormData(event.currentTarget)
    setFilters(Object.fromEntries([...values].flatMap(([key, value]) => {
      const text = String(value).trim()
      if (key === "asset_type" && text === "web") return [["web_assets", "true"]]
      return text ? [[key, text]] : []
    })))
    setPage(1)
    setFocus(undefined)
    setSelected(undefined)
    setHighlight(undefined)
  }

  return <div className="intel-assets">
    <div className="intel-assets-heading"><h1>Asset intelligence</h1>
      <p>Browse supplied evidence and relationships recorded for this pinned assessment.</p></div>
    <form className="intel-assets-filters" onSubmit={submit} key={form}>
      <label>Find an asset<input name="q" type="search" maxLength={4096} /></label>
      <label>Match<select name="exact"><option value="">Partial</option><option value="true">Exact</option></select></label>
      <label>Entity type<select name="asset_type"><option value="">All types</option>
        {Object.entries(assetTypes).map(([key, label]) => <option value={key} key={key}>{label}</option>)}
        <option value="web">URLs and directories</option>
      </select></label>
      <label>Relationship type<select name="relationship"><option value="">All relationships</option>
        {Object.entries(relationshipTypes).map(([key, label]) => <option value={key} key={key}>{label}</option>)}
      </select></label>
      <label>Evidence source<input name="source" maxLength={64} /></label>
      <label>Start date<input name="start" type="date" /></label><label>End date<input name="end" type="date" /></label>
      <label>Validation<select name="validation"><option value="">All recorded assets</option>
        <option value="accepted">Accepted</option><option value="rejected">Rejected</option>
      </select></label>
      <button type="submit" className="intel-assets-button">Apply asset filters</button>
      <button type="button" className="intel-assets-button" onClick={() => {
        setFilters({}); setFocus(undefined); setSelected(undefined); setHighlight(undefined)
        setHideIsolated(false); setPage(1); setForm(form + 1)
      }}>Show all assets</button>
    </form>
    {focus && <div><button type="button" className="intel-assets-button" onClick={() => {
      setFocus(undefined); setPage(1)
    }}>Collapse connected assets</button></div>}
    {result.status === "loading" && <LoadingSkeleton label="Loading asset relationships…" />}
    {result.status === "error" && <ErrorState title="Could not load assets" description={result.message}
      onRetry={() => setRetry(retry + 1)} actionLabel="Retry" />}
    {current && <>
      {current.truncated && <div>
        <p role="status">Evidence window {current.window} includes {current.reviewed} of {current.evidenceTotal} matching records and the available scope domains.</p>
        <div className="asset-window-controls">
          <button type="button" className="intel-assets-button" disabled={current.window <= 1} onClick={() => {
            setFilters({ ...filters, window: String(current.window - 1) }); setPage(1); setSelected(undefined)
          }}>Previous evidence window</button>
          <button type="button" className="intel-assets-button" disabled={current.window >= 10000 || current.window * current.windowSize >= current.evidenceTotal} onClick={() => {
            setFilters({ ...filters, window: String(current.window + 1) }); setPage(1); setSelected(undefined)
          }}>Next evidence window</button>
        </div>
      </div>}
      {current.limited && <p role="status">Graph shows up to 100 relationships on this inventory page.</p>}
      {current.total === 0 ? <EmptyState title="No matching assets" description={filters.validation === "rejected"
        ? "Rejected values are redacted. Review rejection decisions in Audit." : "Adjust the search or choose another assessment."} /> : <>
        <Canvas page={current} selected={selected} highlight={highlight} onSelect={setSelected} hideIsolated={hideIsolated} setHideIsolated={setHideIsolated} />
        <section className="intel-assets-table"><table aria-label="Asset inventory"><thead><tr>
          <th scope="col">Asset</th><th scope="col">Type</th><th scope="col">Observations</th>
          <th scope="col">Latest recorded</th><th scope="col">Validation</th>
        </tr></thead><tbody>{current.items.map((item) => <tr key={item.id}>
          <td><button type="button" className="intel-assets-link" onClick={() => setSelected(item.id)}>{item.value}</button></td>
          <td>{assetTypes[item.type]}</td><td>{item.observations}</td><td>{item.latest ?? missing}</td>
          <td>{statuses[item.validation as keyof typeof statuses] ?? missing}</td>
        </tr>)}</tbody></table></section>
        <Pagination page={page} total={current.total} size={pageSize} onChange={(next) => { setPage(next); setSelected(undefined) }} />
      </>}
    </>}
    {selected && <DetailDrawer title={asset.status === "ready" ? asset.data.asset.value : "Asset details"}
      subtitle="Asset intelligence" onClose={() => { setSelected(undefined); setHighlight(undefined) }}>
      {asset.status === "loading" && <LoadingSkeleton label="Loading asset details…" />}
      {asset.status === "error" && <ErrorState title="Could not load asset" description={asset.message}
        onRetry={() => setRetry(retry + 1)} actionLabel="Retry" />}
      {asset.status === "ready" && <AssetDetails key={selected} data={asset.data} assessment={assessment} assessments={assessments} filters={filters}
        onSelect={(id) => { setSelected(id); setHighlight(undefined) }} onHighlight={setHighlight}
        expand={() => { setFocus(selected); setPage(1); setSelected(undefined); setHighlight(undefined) }} />}
    </DetailDrawer>}
  </div>
}

function Canvas({ page, selected, highlight, onSelect, hideIsolated, setHideIsolated }: {
  page: AssetPage; selected?: string; onSelect: (id: string) => void;
  highlight?: Relationship;
  hideIsolated: boolean; setHideIsolated: (value: boolean) => void;
}) {
  const [zoom, setZoom] = useState(1)
  const [offsets, setOffsets] = useState<Record<string, Point>>({})
  const viewport = useRef<HTMLDivElement>(null)
  const gesture = useRef<Gesture | undefined>(undefined)
  const onPage = new Set(page.items.map((item) => item.id))
  const connected = new Set(page.relationships.filter((edge) => onPage.has(edge.from) && onPage.has(edge.to))
    .flatMap((edge) => [edge.from, edge.to]))
  const items = page.items.filter((item) => !hideIsolated || connected.has(item.id))
  const columnRows = [0, 0, 0, 0]
  const points = new Map(items.map((item) => {
    const column = columns[item.type]
    const offset = offsets[item.id] ?? { x: 0, y: 0 }
    return [item.id, { x: Math.max(0, column * 224 + 18 + offset.x), y: Math.max(0, columnRows[column]++ * 54 + 22 + offset.y) }]
  }))
  const width = Math.max(856, ...Array.from(points.values(), ({ x }) => x + 205))
  const height = Math.max(140, ...Array.from(points.values(), ({ y }) => y + 64))
  const paths = page.relationships.flatMap((edge) => {
    const start = points.get(edge.from)
    const end = points.get(edge.to)
    if (!start || !end) return []
    const from = `${start.x + 90},${start.y + 22}`
    const to = `${end.x + 90},${end.y + 22}`
    const above = Math.max(6, Math.min(start.y, end.y) - 10)
    const route = end.x - start.x > 250 ? [
      from, `${start.x + 192},${start.y + 22}`, `${start.x + 192},${above}`,
      `${end.x - 12},${above}`, `${end.x - 12},${end.y + 22}`, to,
    ].join(" ") : `${from} ${to}`
    return [{ edge, points: route }]
  })

  function start(event: PointerEvent<HTMLElement>, id?: string) {
    if (event.button !== 0 || !viewport.current) return
    if (id) event.stopPropagation()
    event.currentTarget.setPointerCapture(event.pointerId)
    const origin = id ? offsets[id] ?? { x: 0, y: 0 } : { x: viewport.current.scrollLeft, y: viewport.current.scrollTop }
    gesture.current = { pointer: event.pointerId, asset: id, origin, x: event.clientX, y: event.clientY, moved: false }
  }

  function move(event: PointerEvent<HTMLElement>) {
    const drag = gesture.current
    if (!drag || drag.pointer !== event.pointerId || !viewport.current) return
    const x = event.clientX - drag.x
    const y = event.clientY - drag.y
    if (!drag.moved && Math.abs(x) + Math.abs(y) <= 4) return
    drag.moved = true
    if (drag.asset) setOffsets((previous) => ({ ...previous, [drag.asset!]: {
      x: Math.max(-2000, Math.min(2000, drag.origin.x + x / zoom)),
      y: Math.max(-2500, Math.min(2500, drag.origin.y + y / zoom)),
    } }))
    else { viewport.current.scrollLeft = drag.origin.x - x; viewport.current.scrollTop = drag.origin.y - y }
  }

  function position(scale: number) {
    setZoom(scale)
    if (viewport.current) { viewport.current.scrollLeft = 0; viewport.current.scrollTop = 0 }
  }

  function exportSvg() {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg")
    function shape(name: string, attributes: Record<string, string | number>, text?: string) {
      const element = document.createElementNS(svg.namespaceURI, name)
      for (const [key, value] of Object.entries(attributes)) element.setAttribute(key, String(value))
      if (text !== undefined) element.textContent = text
      svg.appendChild(element)
    }
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`)
    shape("title", {}, "AutoRecon asset relationships")
    shape("rect", { width, height, fill: "#0e1a28" })
    for (const path of paths) shape("polyline", { points: path.points, fill: "none", stroke: "#68869b", "stroke-width": 2 })
    for (const item of items) {
      const { x, y } = points.get(item.id)!
      shape("rect", { x, y, width: 180, height: 44, rx: 5, fill: "#192b3c", stroke: "#66869b" })
      shape("text", { x: x + 7, y: y + 15, fill: "#a8c8d8", "font-size": 10 }, assetTypes[item.type])
      shape("text", { x: x + 7, y: y + 33, fill: "#e5eef5", "font-size": 11 }, item.value.length > 25 ? `${item.value.slice(0, 24)}…` : item.value)
    }
    const url = URL.createObjectURL(new Blob([new XMLSerializer().serializeToString(svg)], { type: "image/svg+xml" }))
    const link = document.createElement("a")
    link.href = url
    link.download = "autorecon-assets.svg"
    link.click()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  }

  return <section className="intel-assets">
    <div className="intel-assets-filters intel-graph-filters">
      <button className="intel-assets-button" type="button" aria-label="Zoom out" disabled={zoom <= .2} onClick={() => setZoom(Math.max(.2, zoom - .25))}>−</button>
      <span aria-live="polite">{Math.round(zoom * 100)}%</span>
      <button className="intel-assets-button" type="button" aria-label="Zoom in" disabled={zoom >= 2} onClick={() => setZoom(Math.min(2, zoom + .25))}>+</button>
      <button className="intel-assets-button" type="button" onClick={() => {
        if (viewport.current) position(Math.min(1, viewport.current.clientWidth / width, viewport.current.clientHeight / height))
      }}>Fit graph</button>
      <button className="intel-assets-button" type="button" onClick={() => { setOffsets({}); position(1) }}>Reset graph</button>
      <button className="intel-assets-button" type="button" disabled={!items.length} onClick={exportSvg}>Export SVG</button>
      <label className="asset-toggle"><input type="checkbox" checked={hideIsolated} onChange={(event) => setHideIsolated(event.target.checked)} /> Hide isolated nodes</label>
    </div>
    {items.length === 0 ? <p>No connected nodes on this page.</p> : <div className="intel-graph-viewport" ref={viewport} tabIndex={0} aria-label="Scrollable asset graph"
      onPointerDown={(event) => start(event)} onPointerMove={move} onPointerCancel={() => { gesture.current = undefined }}>
      <div className="asset-graph-surface" style={{ width: width * zoom, height: height * zoom }}>
        <div className="intel-graph-layout" style={{ width, height, transform: `scale(${zoom})` }}>
          <svg width={width} height={height} aria-hidden="true">{paths.map(({ edge, points }) => <polyline key={`${edge.from}:${edge.to}:${edge.type}`}
            points={points} className={(highlight ? edge.from === highlight.from && edge.to === highlight.to && edge.type === highlight.type
              : edge.from === selected || edge.to === selected) ? "edge-active" : ""} />)}</svg>
          {items.map((item) => { const point = points.get(item.id)!; return <button type="button" key={item.id} className="intel-graph-node"
            aria-label={`${assetTypes[item.type]}: ${item.value}`} aria-pressed={selected === item.id} title={item.value}
            style={{ left: point.x, top: point.y }} onPointerDown={(event) => start(event, item.id)} onClick={(event) => {
              if (event.detail === 0 || !gesture.current?.moved) onSelect(item.id)
              gesture.current = undefined
            }}><small>{assetTypes[item.type]}</small><span>{item.value}</span></button> })}
        </div>
      </div>
    </div>}
  </section>
}

const insights = {
  no_observations: "No associated observations", no_imported_http: "No imported HTTP observations in this inventory window",
  unknown_port_states: "Port observations with unknown states", different_reported_port_states: "Different reported port states",
  single_source_relationships: "Relationships supported by one source", latest_evidence_over_90_days: "Latest evidence is over 90 days old",
}

function AssetDetails({ data, assessment, assessments, filters, onSelect, onHighlight, expand }: {
  data: Awaited<ReturnType<typeof loadAsset>>; assessment: AssessmentSummary; assessments: AssessmentSummary[];
  filters: AssetFilters;
  onSelect: (id: string) => void; onHighlight: (edge: Relationship) => void; expand: () => void;
}) {
  const [edge, setEdge] = useState<Relationship>()
  const item = data.asset
  const names = new Map(data.related.map(({ id, value }) => [id, value]))
  names.set(item.id, item.value)
  return <div className="intel-assets">
    <DetailFields fields={[["Asset ID", item.id], ["Entity type", assetTypes[item.type]], ["Assessment ID", assessment.assessment_id],
      ["Scope revision", assessment.revision], ["Related sampled observations", item.observations], ["Evidence sources", item.sources.join(", ") || missing],
      ["First recorded", item.first ?? missing], ["Latest recorded", item.latest ?? missing], ["Validation", statuses[item.validation as keyof typeof statuses] ?? missing]]} />
    {data.truncated && <p>Details use the bounded inventory window.</p>}
    <section><h3>Related assets</h3>{data.related.length ? <>
      <button className="intel-assets-button" type="button" onClick={expand}>Expand connected assets</button>
      <ul>{data.related.map((entry) => <li key={entry.id}><button className="intel-assets-link" type="button" onClick={() => onSelect(entry.id)}>{entry.value}</button></li>)}</ul>
    </> : <p>No linked assets in this window.</p>}</section>
    <section><h3>Relationship details</h3>{data.relationshipTotal > data.relationships.length && <p>Showing the first 30 relationships.</p>}
      <ul>{data.relationships.map((relationship) => <li key={`${relationship.from}:${relationship.to}:${relationship.type}`}>
        <button className="intel-assets-link" type="button" onClick={() => {
          setEdge(relationship); onHighlight(relationship)
        }}>{relationshipTypes[relationship.type]}</button>
      </li>)}</ul>
      {edge && <DetailFields fields={[["Source", names.get(edge.from) ?? edge.from], ["Destination", names.get(edge.to) ?? edge.to],
        ["Verification", edge.verification.replaceAll("_", " ")], ["Supporting observations", edge.count],
        ["Recorded time", edge.evidence.timestamp ?? missing], ["Evidence source", edge.evidence.source ?? missing],
        ["Import batch", edge.evidence.batch_id ?? missing], ["Evidence reference", <a key="record" href={evidenceLocation(assessment, edge.evidence)}>{edge.evidence.id}</a>]]} />}
    </section>
    <section><h3>Associated evidence</h3><ul>{data.evidence.map((row) => <li key={row.id}>
      <a href={evidenceLocation(assessment, row)}>{row.id}</a> · {row.source ?? missing} · {row.timestamp ?? missing}
      {row.batch_id && <p>Batch {row.batch_id}</p>}
    </li>)}</ul></section>
    <section><h3>Recorded batch audit</h3>{data.audit.length ? <ul>{data.audit.map((event) => <li key={event.id}>
      {event.timestamp} · {event.reason} · {event.batch}
    </li>)}</ul> : <p>No retained audit events linked by batch.</p>}</section>
    <section><h3>Evidence insights</h3><ul>{data.insights.map((insight) => {
      const record = data.evidence.find((row) => row.id === insight.evidence);
      return <li key={insight.code}>{insights[insight.code as keyof typeof insights] ?? insight.code} ({insight.count})
        {record && <> · <a href={evidenceLocation(assessment, record)}>Supporting record</a></>}</li>
    })}</ul></section>
    <History asset={item} assessment={assessment} assessments={assessments} filters={filters} />
  </div>
}

function History({ asset, assessment, assessments, filters }: { asset: Asset; assessment: AssessmentSummary; assessments: AssessmentSummary[]; filters: AssetFilters }) {
  const [comparison, setComparison] = useState("")
  const [retry, setRetry] = useState(0)
  const selected = assessments.find((option) => option.assessment_id === comparison && comparison !== assessment.assessment_id)
  const load = useCallback((signal: AbortSignal) => loadAssetHistory(assessment, asset.id, selected!, filters, signal), [assessment, asset.id, selected, filters])
  const result = useReadOnlyQuery(load, Boolean(selected), retry)
  return <section><h3>Asset history</h3><label>Compare with assessment<select value={comparison} onChange={(event) => setComparison(event.target.value)}>
    <option value="">Select an assessment</option>{assessments.filter((option) => option.assessment_id !== assessment.assessment_id)
      .map((option) => <option key={option.assessment_id} value={option.assessment_id}>{option.assessment_id} · rev {option.revision}</option>)}
  </select></label>
    {result.status === "loading" && <LoadingSkeleton label="Comparing recorded assets…" />}
    {result.status === "error" && <ErrorState title="Could not compare assets" description={result.message} onRetry={() => setRetry(retry + 1)} actionLabel="Retry" />}
    {result.status === "ready" && <>
      <p>{result.data.presence === "both" ? "Recorded in both assessments" : result.data.presence === "selected_only" ? "Recorded only in the selected assessment window" : "Recorded only in the comparison assessment window"}.</p>
      <p>{result.data.truncated ? "At least one inventory window is truncated. Records outside the window may affect these results." : "Absence means the asset was not observed in the retained evidence for that assessment."}</p>
      <DetailFields fields={[["Evidence window", result.data.window], ["Comparison scope revision", selected?.revision ?? missing], ["Comparison latest recorded", result.data.comparison?.latest ?? missing],
        ["Reported observations", result.data.changed === null ? missing : result.data.changed ? "Differ" : "Match"],
        ["Relationships only in selected window", result.data.selectedOnly], ["Relationships only in comparison window", result.data.comparisonOnly]]} />
      {([["Selected assessment", assessment, result.data.selectedExamples],
        ["Comparison assessment", selected!, result.data.comparisonExamples]] as const).map(([label, owner, examples]) =>
        examples.length > 0 &&
        <details key={label}><summary>{label} relationship differences</summary><ul>{examples.map(({ source, destination, relationship }) =>
          <li key={`${relationship.from}:${relationship.to}:${relationship.type}`}>{source} → {destination} · <a href={evidenceLocation(owner, relationship.evidence)}>Supporting record</a></li>
        )}</ul></details>)}
    </>}
  </section>
}
