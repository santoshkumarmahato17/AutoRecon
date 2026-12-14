import { fireEvent, render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { MemoryRouter } from "react-router-dom"
import { describe, expect, it, vi } from "vitest"
import { App } from "../App"
import { analyticsFixture, comparisonFixture } from "../test/advancedFixtures"
import { assessmentPage, firstAssessment, secondAssessment } from "../test/apiFixtures"

vi.mock("recharts", () => ({
  ResponsiveContainer: () => <span data-testid="chart" />,
  Bar: () => null, BarChart: () => null, CartesianGrid: () => null,
  Line: () => null, LineChart: () => null, Tooltip: () => null, XAxis: () => null, YAxis: () => null,
}))

function open(path: string, wrongScope = false) {
  const calls: URL[] = []
  vi.stubGlobal("fetch", vi.fn(async (input: string) => {
    const url = new URL(input)
    calls.push(url)
    if (url.pathname === "/api/assessments") return Response.json(assessmentPage())
    if (url.pathname.endsWith("/analytics")) return Response.json(analyticsFixture(url, wrongScope ? secondAssessment : firstAssessment))
    if (url.pathname.endsWith("/comparison")) return Response.json(comparisonFixture(url))
    return new Response(null, { status: 404 })
  }))
  render(<MemoryRouter initialEntries={[path + `&overviewAssessment=${firstAssessment.assessment_id}`]}><App /></MemoryRouter>)
  return { user: userEvent.setup(), calls }
}

describe("advanced assessment intelligence", () => {
  it("renders recorded analytics and submits scoped date, freshness and page filters", async () => {
    const { user, calls } = open("/analytics?analytics=advanced")
    expect(await screen.findByRole("heading", { name: "Analyst summary" })).toBeVisible()
    expect(screen.getByText("25% · Recorded total")).toBeVisible()
    expect(screen.getAllByTestId("chart").length).toBeGreaterThan(3)
    const freshness = screen.getByRole("table", { name: "Recorded evidence age" })
    expect(within(freshness).getByText("Unknown age")).toBeVisible()
    fireEvent.change(screen.getByLabelText("From date (UTC)"), { target: { value: "2026-06-01" } })
    fireEvent.change(screen.getByLabelText("Recent threshold (days)"), { target: { value: "15" } })
    await user.click(screen.getByRole("button", { name: "Apply analytics filters" }))
    expect(await screen.findByRole("heading", { name: "Evidence freshness" })).toBeVisible()
    await user.click(screen.getByRole("button", { name: "Next page" }))
    const pageTwo = await screen.findByRole("table", { name: "Recorded evidence age" })
    expect(within(pageTwo).getByRole("link", { name: "http:21" })).toBeVisible()
    expect(Object.fromEntries(calls.at(-1)!.searchParams)).toMatchObject({ start: "2026-06-01", recent_days: "15", page: "2" })
  })

  it("rejects an analytics response owned by a different assessment", async () => {
    open("/analytics?analytics=advanced", true)
    expect(await screen.findByRole("alert")).toHaveTextContent(/unexpected response/i)
    expect(screen.queryByRole("table", { name: "Recorded evidence age" })).toBeNull()
  })

  it("retains finding link context and distinguishes a zero count from a day with no HTTP records", async () => {
    const { user } = open("/analytics?analytics=advanced")
    const findings = await screen.findByRole("heading", { name: "Data quality" })
    const quality = within(findings.parentElement!)
    const record = quality.getByRole("link", { name: /^hostname:/ })
    const params = new URL(record.getAttribute("href")!, "http://127.0.0.1:4172").searchParams
    expect(params.get("intelHost")).toBe("portal.example.test")
    expect(params.get("intelSource")).toBe("fixture")
    expect(params.get("intelBatch")).toBe("aaaaaaaa-0000-4000-8000-000000000001")
    expect(quality.getByRole("link", { name: /^batch:/ })).toHaveAttribute("href", expect.stringContaining("intelBatch="))
    await user.selectOptions(screen.getByRole("combobox", { name: "Trend series" }), "http")
    await user.click(screen.getByText("View trend values"))
    const table = within(screen.getByRole("table", { name: "HTTP response trends" }))
    expect(table.getByRole("row", { name: /2026-06-01/ })).toHaveTextContent("2026-06-01100000")
    expect(table.getByRole("row", { name: /2026-06-03/ })).toHaveTextContent("Unavailable")
  })

  it("loads historical changes inline after the analyst selects a comparison", async () => {
    const { user, calls } = open("/analytics?analytics=advanced")
    const selector = await screen.findByRole("combobox", { name: "Historical comparison assessment" })
    expect(calls.some((url) => url.pathname.endsWith("/comparison"))).toBe(false)
    await user.selectOptions(selector, secondAssessment.assessment_id)
    expect(await screen.findByText(/rules differ/i)).toBeVisible()
    expect(calls.at(-1)?.searchParams.get("comparison")).toBe(secondAssessment.assessment_id)
  })

  it("shows scope compatibility and opens attributable evidence from the historic comparison", async () => {
    const { user, calls } = open("/compare?comparison=historical")
    const selector = await screen.findByRole("combobox", { name: "Comparison assessment" })
    expect(screen.getByText("Select a second assessment to compare retained evidence.")).toBeVisible()
    await user.selectOptions(selector, secondAssessment.assessment_id)
    expect(await screen.findByText(/pinned scope rules differ/)).toBeVisible()
    await user.selectOptions(screen.getByRole("combobox", { name: "Difference category" }), "relationships")
    const table = await screen.findByRole("table", { name: "Historical evidence differences" })
    await user.click(within(table).getByRole("button", { name: "portal.example.test" }))
    expect(screen.getByRole("link", { name: "http:2" })).toHaveAttribute("href", expect.stringContaining(secondAssessment.assessment_id))
    expect(calls.at(-1)?.searchParams.get("category")).toBe("relationships")
  })
})
