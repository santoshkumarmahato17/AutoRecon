import { webcrypto } from "node:crypto"
import { fireEvent, render, screen } from "@testing-library/react"
import { MemoryRouter } from "react-router-dom"
import { describe, expect, it, vi } from "vitest"
import { App } from "../App"
import { reportManifestDigest, verifyReportFile } from "../services/reports"
import { assessmentPage, firstAssessment, secondAssessment } from "../test/apiFixtures"

vi.mock("recharts", () => ({ ResponsiveContainer: () => null, Bar: () => null,
  BarChart: () => null, CartesianGrid: () => null, Tooltip: () => null, XAxis: () => null, YAxis: () => null }))

const hash = "a".repeat(64)
const generatedAt = "2026-12-14T00:00:00Z"

function open(wrongAssessment = false) {
  sessionStorage.clear()
  const requests: URL[] = []
  vi.stubGlobal("fetch", vi.fn(async (input: string) => {
    const url = new URL(input)
    requests.push(url)
    if (url.pathname === "/api/assessments") return Response.json(assessmentPage())
    if (!url.pathname.endsWith("/report")) return new Response(null, { status: 404 })
    const assessment = wrongAssessment ? secondAssessment : firstAssessment
    const params = url.searchParams
    const format = params.get("format")
    const sections = params.get("sections")!.split(",")
    const metadata = { report_id: "sample-report", report_type: params.get("report_type"), report_schema_version: 2,
      software_version: "0.1.0", assessment_id: assessment.assessment_id, scope_id: assessment.scope_id, scope_revision: assessment.revision,
      comparison_assessment_id: params.get("comparison"),
      snapshot_sha256: hash, generated_at: generatedAt }
    if (format) return Response.json({ metadata, filename: "report.json", content_type: "application/json",
      content_base64: "e30=", artifact_sha256: { "report.json": "b".repeat(64) } })
    return Response.json({ metadata, snapshot: {
      assessment: { assessment_id: assessment.assessment_id, scope_revision: assessment.revision, scope_id: assessment.scope_id, state: "active" },
      executive_summary: { evidence_counts: { hostnames: 31, http: 5 } }, report: {
        report_type: params.get("report_type"), title: "Recorded assessment evidence", sections,
        charts: params.get("charts") === "true", evidence_details: params.get("evidence_details") === "true",
        comparison: params.get("comparison"), start: params.get("start"), end: params.get("end"), page: Number(params.get("page")),
        page_size: Number(params.get("page_size")), inventory_total: 31, limitations: ["Imported observations"], data_sources: ["fixture"],
      }, sections: Object.fromEntries(sections.map((key) => [key, [{ note: "<img src=bad onerror=alert(1)>" }]])),
    } })
  }))
  render(<MemoryRouter initialEntries={[`/reports?overviewAssessment=${firstAssessment.assessment_id}`]}><App /></MemoryRouter>)
  return requests
}

describe("report builder", () => {
  it("previews safe text, keeps exports bound to the preview and records local history", async () => {
    const requests = open()
    fireEvent.click(await screen.findByRole("button", { name: "Preview report" }))
    expect(await screen.findByRole("heading", { name: "Report preview" })).toBeVisible()
    expect(screen.getAllByText("<img src=bad onerror=alert(1)>").length).toBeGreaterThan(0)
    expect(document.querySelector("img[src=bad]")).toBeNull()
    fireEvent.click(screen.getByRole("button", { name: "Generate export" }))
    expect(await screen.findByRole("button", { name: "Download report" })).toBeVisible()
    expect(screen.getByRole("button", { name: "Download manifest" })).toBeVisible()
    expect(requests.at(-1)?.searchParams.get("expected_snapshot")).toBe(hash)
    expect(await screen.findByRole("table", { name: "Generated reports" })).toBeVisible()
    fireEvent.click(screen.getByRole("checkbox", { name: "Include charts" }))
    expect(screen.queryByRole("button", { name: "Generate export" })).toBeNull()
  })

  it("pages a selected inventory and requires a second assessment for a comparison", async () => {
    const requests = open()
    const type = await screen.findByRole("combobox", { name: "Report type" })
    fireEvent.change(type, { target: { value: "inventory" } })
    expect(screen.getByRole("checkbox", { name: "Evidence inventory" })).toBeDisabled()
    fireEvent.click(screen.getByRole("button", { name: "Preview report" }))
    fireEvent.click(await screen.findByRole("button", { name: "Next page" }))
    expect(await screen.findByText("Showing 26–31 of 31")).toBeVisible()
    expect(requests.at(-1)?.searchParams.get("page")).toBe("2")
    fireEvent.change(type, { target: { value: "comparison" } })
    fireEvent.click(screen.getByRole("button", { name: "Preview report" }))
    expect(screen.getByRole("alert")).toHaveTextContent("Choose a second assessment")
    fireEvent.change(screen.getByRole("combobox", { name: "Comparison assessment" }), { target: { value: secondAssessment.assessment_id } })
    fireEvent.click(screen.getByRole("button", { name: "Preview report" }))
    expect(await screen.findByRole("heading", { name: "Report preview" })).toBeVisible()
    expect(requests.at(-1)?.searchParams.get("comparison")).toBe(secondAssessment.assessment_id)
  })

  it.each([
    ["From", "9999-10-03", "9999-10-02", "start", "earlier start date"],
    ["To", "0001-03-30", "0001-03-31", "end", "later end date"],
  ])("validates the implicit 90-day report window for a single %s date", async (label, invalid, valid, parameter, hint) => {
    const requests = open()
    const date = await screen.findByLabelText(`${label} date (UTC)`)
    const preview = screen.getByRole("button", { name: "Preview report" })
    fireEvent.change(date, { target: { value: invalid } })
    fireEvent.click(preview)
    expect(screen.getByRole("alert")).toHaveTextContent(hint)
    expect(requests.some((url) => url.pathname.endsWith("/report"))).toBe(false)
    fireEvent.change(date, { target: { value: valid } })
    fireEvent.click(preview)
    expect(await screen.findByRole("heading", { name: "Report preview" })).toBeVisible()
    expect(requests.at(-1)?.searchParams.get(parameter)).toBe(valid)
  })

  it("refuses a preview bound to another assessment", async () => {
    open(true)
    fireEvent.click(await screen.findByRole("button", { name: "Preview report" }))
    expect(await screen.findByRole("alert")).toHaveTextContent(/unexpected response/i)
    expect(screen.queryByRole("heading", { name: "Report preview" })).toBeNull()
  })

  it("checks local artifact bytes against a saved SHA-256 digest", async () => {
    vi.stubGlobal("crypto", webcrypto)
    const bytes = new TextEncoder().encode("hello")
    const file = { size: bytes.byteLength, arrayBuffer: async () => bytes.buffer } as Blob
    await expect(verifyReportFile(file, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")).resolves.toBe(true)
    await expect(verifyReportFile(file, hash)).resolves.toBe(false)
  })

  it("reads a local manifest only for the selected assessment and a supported report file", async () => {
    const manifest = { metadata: { assessment_id: firstAssessment.assessment_id, scope_revision: firstAssessment.revision,
      snapshot_sha256: hash }, artifact_sha256: { "report.json": hash } }
    const file = (value: unknown) => ({ size: 256, text: async () => JSON.stringify(value) }) as Blob
    await expect(reportManifestDigest(file(manifest), firstAssessment)).resolves.toBe(hash)
    await expect(reportManifestDigest(file(manifest), secondAssessment)).rejects.toMatchObject({ kind: "invalid" })
    await expect(reportManifestDigest(file({ ...manifest, artifact_sha256: { "../report.json": hash } }), firstAssessment))
      .rejects.toMatchObject({ kind: "invalid" })
  })
})
