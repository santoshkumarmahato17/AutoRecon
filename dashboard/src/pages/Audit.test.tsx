import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { MemoryRouter } from "react-router-dom"
import { describe, expect, it, vi } from "vitest"
import { App } from "../App"
import { assessmentPage, auditEvent, auditPage, firstAssessment, hostnamePage, secondAssessment } from "../test/apiFixtures"

function mount(path = "/audit") {
  render(<MemoryRouter initialEntries={[`${path}?overviewAssessment=${firstAssessment.assessment_id}`]}><App /></MemoryRouter>)
  return userEvent.setup()
}

const auditTable = () => screen.findByRole("table", { name: "Audit records" })

describe("live audit", () => {
  it("shows recorded fields in UTC and distinguishes unknown codes, absent targets, and unrecorded decisions", async () => {
    const rows = [
      auditEvent({ occurred_at: "2026-06-01T02:03:04+02:00" }),
      auditEvent({ event_id: 2, kind: "authorization", allowed: true, reason: "assessment_acknowledged" }),
      auditEvent({ event_id: 3, kind: "unrecognized", allowed: null, reason: "unrecognized" }),
    ]
    vi.stubGlobal("fetch", vi.fn(async (address: string) => Response.json(
      new URL(address).pathname === "/api/assessments" ? assessmentPage() : auditPage(firstAssessment, rows),
    )))
    const user = mount()
    const evidence = within(await auditTable())
    expect(evidence.getByText(/12:03:04 AM UTC/)).toBeVisible()
    expect(evidence.getByText("Denied")).toBeVisible()
    expect(evidence.getByText("Allowed")).toBeVisible()
    expect(evidence.getByText("Unrecorded")).toBeVisible()
    expect(evidence.getAllByText("Unrecognized")).toHaveLength(2)
    await user.click(evidence.getByRole("button", { name: "Details for Hostname import, event 1" }))
    const drawer = within(screen.getByRole("complementary", { name: "Hostname import" }))
    expect(drawer.getByText(firstAssessment.assessment_id)).toBeVisible()
    expect(drawer.getByText(firstAssessment.scope_id)).toBeVisible()
    expect(drawer.getByText("Revision 2")).toBeVisible()
    expect(drawer.getByText("outside_parent_domain")).toBeVisible()
    expect(drawer.getByText("Not recorded")).toBeVisible()
    expect(drawer.queryByRole("button", { name: /delete|edit|cleanup/i })).not.toBeInTheDocument()
  })

  it("opens retained hostname rejections in the existing assessment", async () => {
    const fetch = vi.fn(async (address: string) => {
      const { pathname } = new URL(address)
      if (pathname === "/api/assessments") return Response.json(assessmentPage())
      if (pathname.endsWith("/hostnames")) return Response.json(hostnamePage())
      return Response.json(auditPage())
    })
    vi.stubGlobal("fetch", fetch)
    const user = mount("/hostnames")
    await user.click(await screen.findByRole("link", { name: "View hostname rejections" }))
    expect(await auditTable()).toBeVisible()
    expect(screen.getByRole("combobox", { name: "Assessment" })).toHaveValue(firstAssessment.assessment_id)
    expect(screen.getByRole("combobox", { name: "Decision" })).toHaveValue("denied")
    expect(screen.getByRole("combobox", { name: "Event type" })).toHaveValue("hostname_import")
    const address = new URL(fetch.mock.calls.at(-1)![0])
    expect(address.pathname).toBe(`/api/assessments/${firstAssessment.assessment_id}/audit`)
    expect(Object.fromEntries(address.searchParams)).toMatchObject({ revision: "2", decision: "denied", kind: "hostname_import" })
  })

  it("shows port and directory import decisions and submits their filter codes", async () => {
    const rows = [
      auditEvent({ kind: "port_import", reason: "port_observation_accepted", allowed: true }),
      auditEvent({ event_id: 2, kind: "directory_import", reason: "directory_observation_accepted", allowed: true }),
    ]
    const fetch = vi.fn(async (address: string) => {
      const url = new URL(address)
      if (url.pathname === "/api/assessments") return Response.json(assessmentPage())
      return Response.json(auditPage(firstAssessment, rows.filter((row) =>
        !url.searchParams.has("kind") || url.searchParams.get("kind") === row.kind)))
    })
    vi.stubGlobal("fetch", fetch)
    const user = mount()
    const table = within(await auditTable())
    expect(table.getByRole("cell", { name: "Port import" })).toBeVisible()
    expect(table.getByRole("cell", { name: "Directory import" })).toBeVisible()
    await user.selectOptions(screen.getByRole("combobox", { name: "Event type" }), "directory_import")
    await user.selectOptions(screen.getByRole("combobox", { name: "Reason code" }), "directory_observation_accepted")
    expect(Object.fromEntries(new URL(fetch.mock.calls.at(-1)![0]).searchParams)).toMatchObject({
      kind: "directory_import", reason: "directory_observation_accepted",
    })
    expect(within(await auditTable()).getByRole("cell", { name: "directory_observation_accepted" })).toBeVisible()
  })

  it("sends UTC dates, an exact reason, event kind and decision, and renders filtered empty results", async () => {
    const queries: URLSearchParams[] = []
    vi.stubGlobal("fetch", vi.fn(async (address: string) => {
      const url = new URL(address)
      if (url.pathname === "/api/assessments") return Response.json(assessmentPage())
      queries.push(url.searchParams)
      return Response.json(auditPage(firstAssessment, url.searchParams.has("decision") ? [] : [auditEvent()]))
    }))
    const user = mount()
    await auditTable()
    await user.selectOptions(screen.getByRole("combobox", { name: "Decision" }), "unrecorded")
    expect(await screen.findByRole("heading", { name: "No matching audit records" })).toBeVisible()
    await user.selectOptions(screen.getByRole("combobox", { name: "Event type" }), "peer")
    await user.selectOptions(screen.getByRole("combobox", { name: "Reason code" }), "peer_mismatch")
    await user.click(screen.getByText("Date range", { exact: true }))
    fireEvent.change(screen.getByLabelText("From (UTC)"), { target: { value: "2026-06-01" } })
    fireEvent.change(screen.getByLabelText("Through (UTC)"), { target: { value: "2026-06-07" } })
    await waitFor(() => expect(Object.fromEntries(queries.at(-1)!)).toMatchObject({
      page: "1", kind: "peer", decision: "unrecorded", reason: "peer_mismatch",
      from: "2026-06-01T00:00:00.000Z", to: "2026-06-08T00:00:00.000Z",
    }))
  })

  it("sorts timestamps and resets server pagination on filter changes", async () => {
    const queries: URLSearchParams[] = []
    vi.stubGlobal("fetch", vi.fn(async (address: string) => {
      const url = new URL(address)
      if (url.pathname === "/api/assessments") return Response.json(assessmentPage())
      queries.push(url.searchParams)
      const page = Number(url.searchParams.get("page"))
      const size = Number(url.searchParams.get("page_size"))
      const total = size === 5 ? 6 : 1
      const rows = Array.from({ length: Math.min(size, total - (page - 1) * size) }, (_, index) => auditEvent({ event_id: page * size + index }))
      return Response.json(auditPage(firstAssessment, rows, page, size, total))
    }))
    const user = mount()
    await user.click(within(await auditTable()).getByRole("button", { name: "Timestamp (UTC)" }))
    expect(queries.at(-1)?.get("sort")).toBe("occurred_at")
    expect(queries.at(-1)?.get("direction")).toBe("asc")
    await user.selectOptions(await screen.findByRole("combobox", { name: "Rows per page" }), "5")
    await screen.findByText("Showing 1–5 of 6")
    await user.click(screen.getByRole("button", { name: "Next page" }))
    await screen.findByText("Showing 6–6 of 6")
    await user.selectOptions(screen.getByRole("combobox", { name: "Decision" }), "denied")
    expect(await screen.findByText("Showing 1–5 of 6")).toBeVisible()
    expect(queries.at(-1)?.get("page")).toBe("1")
  })

  it("clears details on refresh and ignores an outstanding response after switching assessments", async () => {
    let finish!: (response: Response) => void
    const previous = new Promise<Response>((resolve) => { finish = resolve })
    let firstRequests = 0
    const fetch = vi.fn(async (address: string, _request: RequestInit) => {
      const url = new URL(address)
      if (url.pathname === "/api/assessments") return Response.json(assessmentPage())
      if (url.pathname.includes(secondAssessment.assessment_id)) return Response.json(auditPage(secondAssessment, [
        auditEvent({ kind: "http_import", event_id: 2, allowed: true, reason: "reachable" }),
      ]))
      return ++firstRequests === 1 ? Response.json(auditPage()) : previous
    })
    vi.stubGlobal("fetch", fetch)
    const user = mount()
    await user.click(within(await auditTable()).getByRole("button", { name: "Details for Hostname import, event 1" }))
    await user.click(screen.getByRole("button", { name: "Refresh audit" }))
    expect(screen.getByText("Loading audit records…")).toBeVisible()
    expect(screen.queryByRole("complementary", { name: "Hostname import" })).not.toBeInTheDocument()
    await user.selectOptions(screen.getByRole("combobox", { name: "Assessment" }), secondAssessment.assessment_id)
    expect(within(await auditTable()).getByText("Revision 7")).toBeVisible()
    expect(fetch.mock.calls[2][1].signal?.aborted).toBe(true)
    await act(async () => finish(Response.json(auditPage())))
    expect(within(await auditTable()).getByText("HTTP import")).toBeVisible()
    expect(within(await auditTable()).queryByText("outside_parent_domain")).not.toBeInTheDocument()
  })

  it("retries a redacted audit error and shows the unfiltered empty state", async () => {
    vi.stubGlobal("fetch", vi.fn()
      .mockResolvedValueOnce(Response.json(assessmentPage()))
      .mockResolvedValueOnce(Response.json({ detail: "private path" }, { status: 503 }))
      .mockResolvedValueOnce(Response.json(auditPage(firstAssessment, []))))
    const user = mount()
    expect(await screen.findByRole("heading", { name: "Could not load audit records" })).toBeVisible()
    expect(screen.getByRole("alert")).not.toHaveTextContent("private path")
    await user.click(screen.getByRole("button", { name: "Retry" }))
    expect(await screen.findByRole("heading", { name: "No retained audit records" })).toBeVisible()
  })
})
