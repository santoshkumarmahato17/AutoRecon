import { fireEvent, render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { MemoryRouter } from "react-router-dom"
import { describe, expect, it, vi } from "vitest"
import { App } from "../App"
import { assessmentPage, firstAssessment, secondAssessment } from "../test/apiFixtures"

vi.mock("recharts", () => ({
  ResponsiveContainer: () => <span data-testid="chart" />,
  Bar: () => null, BarChart: () => null, CartesianGrid: () => null,
  Line: () => null, LineChart: () => null, Tooltip: () => null, XAxis: () => null, YAxis: () => null,
}))

const stamp = "2026-06-01T10:00:00Z"
const batch = "00000000-0000-4000-8000-000000000004"
function summary(assess = firstAssessment) {
  return {
    assessment_id: assess.assessment_id, revision: assess.revision, state: "active",
    counts: { hostnames: 10, http: 2, ports: 3, directories: 4, batches: 1, accepted: 6, rejected: 3, duplicates: 1, invalid: 2 },
    assessments: { total: 2, active: 2, completed: 0, archived: 0, cancelled: 0, unknown: 0 },
    http_status: { "2xx": 2 }, port_states: { open: 2, unknown: 1 }, directory_status: { "2xx": 4 },
    activity: [{ date: "2026-06-01", imports: 1, evidence: 19 }],
    timeline: [
      { id: "batch:1", timestamp: stamp, category: "import_batch", reason: "import_recorded", outcome: "allowed", batch_id: batch },
      { id: "audit:1", timestamp: stamp, category: "authorization", reason: "initial_approval", outcome: "allowed", batch_id: null },
    ],
    latest_activity: stamp, created_at: stamp, approved_domains: [],
  }
}

function fixtures() {
  return vi.fn(async (input: string) => {
    const url = new URL(input)
    if (url.pathname === "/api/assessments") return Response.json(assessmentPage())
    if (url.pathname === "/api/system/health") return Response.json({
      status: "ok", schema_version: 1, size_bytes: 2048, api_version: "0.1.0", integrity: null,
      counts: { assessments: 2, hostnames: 10, http: 2, ports: 3, directories: 4, batches: 1 },
    })
    const assess = url.pathname.includes(secondAssessment.assessment_id) ? secondAssessment : firstAssessment
    if (url.pathname.endsWith("/evidence")) {
      const kind = url.searchParams.get("kind")
      const items = kind === "port" ? [{
        id: 1, kind, hostname: "app.example.test", original: null, normalized: "app.example.test",
        port: 443, source: "fixture", batch_id: null, timestamp: stamp, status: null,
        state: assess === firstAssessment ? "open" : "closed", origin: null,
      }] : []
      return Response.json({ assessment_id: assess.assessment_id, revision: assess.revision,
        page: 1, page_size: 50, total: items.length, items })
    }
    return Response.json(summary(assess))
  })
}

function open(path: string, selected = true) {
  render(<MemoryRouter initialEntries={[path + (selected ? `?overviewAssessment=${firstAssessment.assessment_id}` : "")]}><App /></MemoryRouter>)
  return userEvent.setup()
}

describe("assessment intelligence", () => {
  it("shows real scoped metrics, chart values and the selected revision", async () => {
    vi.stubGlobal("fetch", fixtures())
    const user = open("/intelligence")
    expect(await screen.findByRole("heading", { name: "Evidence distribution" })).toBeVisible()
    expect(screen.getByText("Pinned scope revision 2")).toBeVisible()
    expect(screen.getAllByTestId("chart")).toHaveLength(5)
    await user.selectOptions(screen.getByRole("combobox", { name: "Assessment" }), secondAssessment.assessment_id)
    expect(await screen.findByText("Pinned scope revision 7")).toBeVisible()
    expect(screen.queryByText("Pinned scope revision 2")).not.toBeInTheDocument()
  })

  it("opens workflow details and leaves denied imports and unrecorded reports incomplete", async () => {
    vi.stubGlobal("fetch", vi.fn(async (input: string) => {
      if (new URL(input).pathname === "/api/assessments") return Response.json(assessmentPage())
      const data = summary()
      data.counts.batches = 0
      data.timeline = [{ id: "audit:2", timestamp: stamp, category: "port_import", outcome: "denied", reason: "out_of_scope", batch_id: null }]
      return Response.json(data)
    }))
    const user = open("/workflow")
    const importStage = await screen.findByRole("button", { name: /Evidence import/ })
    expect(within(importStage).getByText(/Status unavailable/)).toBeVisible()
    await user.click(await screen.findByRole("button", { name: /Report generation/ }))
    const details = screen.getByRole("complementary", { name: "Report generation" })
    expect(within(details).getByText(/Status unavailable/)).toBeVisible()
    expect(within(details).getByText(/not stored as an assessment event/)).toBeVisible()
    await user.click(within(details).getByRole("button", { name: "Close details" }))
    expect(details).not.toBeInTheDocument()
  })

  it("filters stored timeline events and offers a scoped batch link", async () => {
    vi.stubGlobal("fetch", fixtures())
    const user = open("/timeline")
    expect(await screen.findByRole("link", { name: `Batch ${batch}` })).toHaveAttribute("href",
      `/evidence?overviewAssessment=${firstAssessment.assessment_id}&intelBatch=${batch}`)
    await user.selectOptions(screen.getByRole("combobox", { name: "Event category" }), "authorization")
    expect(screen.queryByRole("link", { name: `Batch ${batch}` })).not.toBeInTheDocument()
    expect(screen.getByText(/initial approval/)).toBeVisible()
  })

  it("explains a reversed timeline range and recovers when its dates are corrected", async () => {
    const fetch = fixtures()
    vi.stubGlobal("fetch", fetch)
    open("/timeline")
    const link = () => screen.queryByRole("link", { name: `Batch ${batch}` })
    expect(await screen.findByRole("link", { name: `Batch ${batch}` })).toBeVisible()
    const requests = fetch.mock.calls.length
    fireEvent.change(screen.getByLabelText("From date"), { target: { value: "2026-06-01" } })
    const end = screen.getByLabelText("To date")
    fireEvent.change(end, { target: { value: "2026-05-31" } })
    expect(screen.getByRole("alert")).toHaveTextContent("Choose an end date on or after the start date.")
    expect(link()).not.toBeInTheDocument()
    expect(screen.queryByText("No recorded activity matches this view.")).not.toBeInTheDocument()
    fireEvent.change(end, { target: { value: "2026-06-01" } })
    expect(screen.queryByRole("alert")).not.toBeInTheDocument()
    expect(link()).toBeVisible()
    expect(fetch).toHaveBeenCalledTimes(requests)
  })

  it("shows aggregate and sampled differences with both pinned revisions", async () => {
    vi.stubGlobal("fetch", fixtures())
    const user = open("/compare")
    await user.selectOptions(await screen.findByRole("combobox", { name: "Comparison assessment" }), secondAssessment.assessment_id)
    expect(await screen.findByRole("heading", { name: "Sampled observation differences" })).toBeVisible()
    const row = screen.getByRole("row", { name: /app.example.test.*open.*closed.*Reported states differ/ })
    expect(row).toBeVisible()
    expect(screen.getByText(`${firstAssessment.assessment_id} · rev 2`)).toBeVisible()
    expect(screen.getAllByText(`${secondAssessment.assessment_id} · rev 7`)).toHaveLength(2)
  })

  it("shows health without assessment selection and leaves integrity unverified", async () => {
    vi.stubGlobal("fetch", fixtures())
    open("/system", false)
    expect(await screen.findByRole("heading", { name: "Local installation" })).toBeVisible()
    expect(screen.getByText(/Unavailable · verify with the CLI/)).toBeVisible()
    expect(screen.getByText("2,048 bytes")).toBeVisible()
  })

  it("shows loading and refuses a response bound to another assessment", async () => {
    vi.stubGlobal("fetch", vi.fn(async (input: string) => Response.json(
      new URL(input).pathname === "/api/assessments" ? assessmentPage() : summary(secondAssessment),
    )))
    open("/intelligence")
    expect(screen.getByRole("status")).toHaveTextContent("Loading local assessments")
    expect(await screen.findByRole("alert")).toHaveTextContent("unexpected response")
  })
})
