import { act, fireEvent, render, screen, within } from "@testing-library/react"
import { MemoryRouter } from "react-router-dom"
import { afterEach, describe, expect, it, vi } from "vitest"
import { firstAssessment } from "../test/apiFixtures"
import { monitoringPage } from "../test/monitoringFixtures"
import { NotificationCenter } from "./NotificationCenter"

function open() {
  return render(<MemoryRouter><NotificationCenter assessmentId={firstAssessment.assessment_id}
    assessments={[firstAssessment]} refreshVersion={0} /></MemoryRouter>)
}

describe("Notification Center", () => {
  afterEach(() => { vi.useRealTimers() })

  it("renders global CLI entries, their resolved state and their operation reference", async () => {
    const attempt = "abc10000-0000-4000-8000-000000000001"
    vi.stubGlobal("fetch", vi.fn(async (address: string) => {
      const page = monitoringPage(new URL(address))
      const event = { ...page.items[0], id: "cli:1234", title: "Database backup completed",
        category: "database", source: "cli", event_type: "operational", assessment_id: null,
        revision: null, batch_id: null, attempt_id: attempt, outcome: "succeeded", status: "resolved" }
      return Response.json({ ...page, items: [event], total: 1, journal_status: "ready",
        counts: { total: 1, new: 0, warning: 0, error: 0, critical: 0 } })
    }))
    render(<MemoryRouter><NotificationCenter assessments={[]} refreshVersion={0} /></MemoryRouter>)
    fireEvent.click(await screen.findByRole("button", { name: "Database backup completed" }))
    const detail = within(screen.getByRole("complementary", { name: "Database backup completed" }))
    expect(detail.getByText("Resolved")).toBeVisible()
    expect(detail.getByText(attempt)).toBeVisible()
    expect(detail.getByText("CLI journal")).toBeVisible()
  })

  it("filters, paginates and links details to the pinned batch", async () => {
    const fetch = vi.fn(async (address: string) => Response.json(monitoringPage(new URL(address))))
    vi.stubGlobal("fetch", fetch)
    open()
    const first = await screen.findByRole("button", { name: "Import rejection threshold reached" })
    fireEvent.click(first)
    const details = within(screen.getByRole("complementary", { name: "Import rejection threshold reached" }))
    expect(details.getByRole("link", { name: "Open import batch evidence" })).toHaveAttribute("href",
      `/evidence?overviewAssessment=${firstAssessment.assessment_id}&intelBatch=abc10000-0000-4000-8000-000000000001`)
    fireEvent.click(details.getByRole("button", { name: "Close details" }))
    fireEvent.click(screen.getByRole("button", { name: "Next page" }))
    expect(await screen.findByRole("button", { name: "Retained event 17" })).toBeVisible()
    fireEvent.change(screen.getByLabelText("Category"), { target: { value: "evidence" } })
    fireEvent.change(screen.getByLabelText("Severity"), { target: { value: "warning" } })
    fireEvent.change(screen.getByLabelText("Search events"), { target: { value: "threshold" } })
    fireEvent.click(screen.getByRole("button", { name: "Apply event filters" }))
    expect(await screen.findByRole("button", { name: "Import rejection threshold reached" })).toBeVisible()
    expect(Object.fromEntries(new URL(fetch.mock.calls.at(-1)![0]).searchParams)).toMatchObject({
      assessment: firstAssessment.assessment_id, page: "1", severity: "warning", category: "evidence", q: "threshold",
    })
    fireEvent.change(screen.getByLabelText("Search events"), { target: { value: "absent" } })
    fireEvent.click(screen.getByRole("button", { name: "Apply event filters" }))
    expect(await screen.findByRole("heading", { name: "No matching events" })).toBeVisible()
  })

  it("reports API failures and retries into the returned database condition", async () => {
    const fetch = vi.fn()
      .mockResolvedValueOnce(new Response(null, { status: 503 }))
      .mockImplementation(async (address: string) => Response.json(monitoringPage(new URL(address), true)))
    vi.stubGlobal("fetch", fetch)
    open()
    expect(await screen.findByRole("heading", { name: "Could not refresh event monitoring" })).toBeVisible()
    fireEvent.click(screen.getByRole("button", { name: "Retry" }))
    expect(await screen.findByRole("heading", { name: "Database unavailable" })).toBeVisible()
    expect(screen.getByRole("alert")).toHaveTextContent("unsupported")
  })

  it("schedules after completion, suspends when hidden and aborts on leaving", async () => {
    vi.useFakeTimers()
    let visibility = "visible"
    const property = vi.spyOn(document, "visibilityState", "get").mockImplementation(() => visibility as DocumentVisibilityState)
    const fetch = vi.fn()
      .mockImplementationOnce(async (address: string) => Response.json(monitoringPage(new URL(address))))
      .mockImplementation(() => new Promise<Response>(() => {}))
    vi.stubGlobal("fetch", fetch)
    const mounted = open()
    await act(async () => { await vi.advanceTimersByTimeAsync(1) })
    expect(fetch).toHaveBeenCalledTimes(1)
    expect(screen.getByRole("status")).toHaveTextContent("Dec 1, 2026")
    visibility = "hidden"
    document.dispatchEvent(new Event("visibilitychange"))
    await act(async () => { await vi.advanceTimersByTimeAsync(30_000) })
    expect(fetch).toHaveBeenCalledTimes(1)
    visibility = "visible"
    document.dispatchEvent(new Event("visibilitychange"))
    await act(async () => { await vi.advanceTimersByTimeAsync(15_000) })
    expect(fetch).toHaveBeenCalledTimes(2)
    await act(async () => { await vi.advanceTimersByTimeAsync(4_000) })
    expect(fetch).toHaveBeenCalledTimes(2)
    const { signal } = fetch.mock.calls.at(-1)![1]
    mounted.unmount()
    expect(signal.aborted).toBe(true)
    property.mockRestore()
  })
})
