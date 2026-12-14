import { describe, expect, it, vi } from "vitest"
import { assessmentPage, auditEvent, auditPage, firstAssessment, hostnameDetail, hostnamePage, hostnameRow, observationPage, observationRow, overviewFixture, secondAssessment } from "../test/apiFixtures"
import { createDashboardClient } from "./client"

const base = "http://127.0.0.1:8765"
const signal = () => new AbortController().signal
const hostnameQuery = { page: 1, page_size: 25, sort: "hostname", direction: "asc" } as const
const detailQuery = { page_size: 5, provenance_page: 1, observation_page: 1 }
const observationQuery = { page: 1, page_size: 25, sort: "observed_at", direction: "desc" } as const
const auditQuery = { page: 1, page_size: 25, direction: "desc" } as const

describe("local dashboard API client", () => {
  it("allows scoped analytics and comparison while blocking arbitrary intelligence paths", async () => {
    const fetch = vi.fn().mockImplementation(async () => Response.json({ ready: true }))
    vi.stubGlobal("fetch", fetch)
    const api = createDashboardClient(base)
    const prefix = `/api/intelligence/${firstAssessment.assessment_id}`
    for (const path of [`${prefix}/analytics?page=1`, `${prefix}/comparison?comparison=${secondAssessment.assessment_id}`]) {
      await expect(api.intelligenceRead(path, (data) => data, signal())).resolves.toEqual({ ready: true })
      expect(fetch).toHaveBeenLastCalledWith(`${base}${path}`, expect.objectContaining({ method: "GET", credentials: "omit" }))
    }
    expect(() => api.intelligenceRead(`${prefix}/analytics/export`, (data) => data, signal())).toThrow()
    expect(fetch).toHaveBeenCalledTimes(2)
  })

  it("loads assessment pages using GET without credentials or redirects", async () => {
    const fetch = vi.fn()
      .mockResolvedValueOnce(Response.json({ ...assessmentPage([firstAssessment]), total: 101 }))
      .mockResolvedValueOnce(Response.json({ ...assessmentPage([secondAssessment]), page: 2, total: 101 }))
    vi.stubGlobal("fetch", fetch)
    await expect(createDashboardClient(base).assessments(signal())).resolves.toEqual([firstAssessment, secondAssessment])
    expect(fetch).toHaveBeenNthCalledWith(1, `${base}/api/assessments?page=1&page_size=100`, expect.objectContaining({ method: "GET", credentials: "omit", redirect: "error" }))
    expect(fetch).toHaveBeenNthCalledWith(2, `${base}/api/assessments?page=2&page_size=100`, expect.anything())
  })

  it("loads a typed overview for the selected immutable context", async () => {
    const fetch = vi.fn().mockResolvedValue(Response.json(overviewFixture()))
    vi.stubGlobal("fetch", fetch)
    await expect(createDashboardClient(base).overview(firstAssessment, 7, signal())).resolves.toEqual(overviewFixture())
    expect(fetch).toHaveBeenCalledWith(`${base}/api/assessments/${firstAssessment.assessment_id}/overview?days=7`, expect.anything())
  })

  it("redacts internal details from network and HTTP errors", async () => {
    const secret = "C:/private/assessments.sqlite"
    vi.stubGlobal("fetch", vi.fn().mockRejectedValueOnce(new Error(secret))
      .mockResolvedValueOnce(Response.json({ detail: secret }, { status: 503 })))
    const api = createDashboardClient(base)
    await expect(api.assessments(signal())).rejects.toMatchObject({ kind: "network", message: expect.not.stringContaining(secret) })
    await expect(api.assessments(signal())).rejects.toMatchObject({ kind: "http", message: expect.not.stringContaining(secret) })
  })

  it("rejects malformed data, an unexpected assessment and a mismatched pinned revision", async () => {
    const wronglyPinned = overviewFixture()
    wronglyPinned.scope.pinned.revision = 8
    vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(new Response("not JSON"))
      .mockResolvedValueOnce(Response.json({ ...assessmentPage(), items: [{ revision: 2 }] }))
      .mockResolvedValueOnce(Response.json(overviewFixture(secondAssessment)))
      .mockResolvedValueOnce(Response.json(wronglyPinned)))
    const api = createDashboardClient(base)
    for (let attempt = 0; attempt < 2; attempt++) {
      await expect(api.assessments(signal())).rejects.toMatchObject({ kind: "invalid" })
    }
    for (let attempt = 0; attempt < 2; attempt++) {
      await expect(api.overview(firstAssessment, 30, signal())).rejects.toMatchObject({ kind: "invalid" })
    }
  })

  it("aborts a hanging request on timeout", async () => {
    vi.stubGlobal("fetch", vi.fn((_url: string, options: RequestInit) => new Promise((_resolve, reject) => {
      options.signal?.addEventListener("abort", () => reject(new DOMException("Aborted", "AbortError")), { once: true })
    })))
    await expect(createDashboardClient(base, 5).assessments(signal())).rejects.toMatchObject({ kind: "timeout" })
  })

  it("encodes hostname search literally and sends only allowlisted query parameters", async () => {
    const fetch = vi.fn().mockResolvedValue(Response.json(hostnamePage()))
    vi.stubGlobal("fetch", fetch)
    await expect(createDashboardClient(base).hostnames(firstAssessment, {
      ...hostnameQuery, q: "%&page=99", source: "source.A", decision: "accepted", has_observation: false,
    }, signal())).resolves.toEqual(hostnamePage())
    const [address, request] = fetch.mock.calls[0]
    const url = new URL(address)
    expect(url.pathname).toBe(`/api/assessments/${firstAssessment.assessment_id}/hostnames`)
    expect(Object.fromEntries(url.searchParams)).toEqual({
      page: "1", page_size: "25", sort: "hostname", direction: "asc",
      q: "%&page=99", source: "source.A", decision: "accepted", has_observation: "false",
    })
    expect(request).toMatchObject({ method: "GET", credentials: "omit", redirect: "error" })
  })

  it("rejects unsafe input before fetching", async () => {
    const fetch = vi.fn()
    vi.stubGlobal("fetch", fetch)
    const api = createDashboardClient(base)
    await expect(api.hostnames(firstAssessment, { ...hostnameQuery, source: "inventory\n" }, signal())).rejects.toMatchObject({ kind: "query" })
    await expect(api.hostnames(firstAssessment, { ...hostnameQuery, page: 10001 }, signal())).rejects.toMatchObject({ kind: "query" })
    await expect(api.hostnameDetail(firstAssessment, "../audit", detailQuery, signal())).rejects.toMatchObject({ kind: "query" })
    expect(fetch).not.toHaveBeenCalled()
  })

  it("rejects a mismatched revision or details containing another hostname", async () => {
    const detail = hostnameDetail(firstAssessment, hostnameRow("api.example.test", 1))
    detail.observations.items[0].hostname = "other.example.test"
    const fetch = vi.fn()
      .mockResolvedValueOnce(Response.json(hostnamePage(secondAssessment)))
      .mockResolvedValueOnce(Response.json({ ...hostnamePage(), revision: 7 }))
      .mockResolvedValueOnce(Response.json(detail))
    vi.stubGlobal("fetch", fetch)
    const api = createDashboardClient(base)
    await expect(api.hostnames(firstAssessment, hostnameQuery, signal())).rejects.toMatchObject({ kind: "invalid" })
    await expect(api.hostnames(firstAssessment, hostnameQuery, signal())).rejects.toMatchObject({ kind: "invalid" })
    await expect(api.hostnameDetail(firstAssessment, "api.example.test", detailQuery, signal())).rejects.toMatchObject({ kind: "invalid" })
  })

  it("reads a typed scoped observation page with the supported filters", async () => {
    const response = observationPage(firstAssessment, [observationRow()], 2, 5, 6)
    const fetch = vi.fn().mockResolvedValue(Response.json(response))
    vi.stubGlobal("fetch", fetch)
    const filters = {
      hostname: "api.example.test", scheme: "https", http_status: 403, status_family: "4xx", outcome: "reachable",
      tls_status: "unknown", from: "2026-06-01T00:00:00Z", to: "2026-06-03T00:00:00Z",
    } as const
    await expect(createDashboardClient(base).observations(firstAssessment, {
      ...filters, page: 2, page_size: 5, sort: "http_status", direction: "asc",
    }, signal())).resolves.toEqual(response)
    const [address, request] = fetch.mock.calls[0]
    const url = new URL(address)
    expect(url.pathname).toBe(`/api/assessments/${firstAssessment.assessment_id}/observations`)
    expect(Object.fromEntries(url.searchParams)).toEqual({
      ...filters, http_status: "403", page: "2", page_size: "5", sort: "http_status", direction: "asc",
    })
    expect(request).toMatchObject({ method: "GET", credentials: "omit", redirect: "error" })
  })

  it("rejects unsupported observation filters and invalid dates before requesting data", async () => {
    const fetch = vi.fn()
    vi.stubGlobal("fetch", fetch)
    const api = createDashboardClient(base)
    for (const filters of [
      { hostname: "../details" }, { http_status: 600 },
      { from: "2026-01-01T00:00:00Z", to: "2027-01-03T00:00:00Z" },
      { from: "2026-06-02T00:00:00Z", to: "2026-06-01T00:00:00Z" },
      { to: "2026-06-01T00:00:00" },
    ]) {
      await expect(api.observations(firstAssessment, { ...observationQuery, ...filters }, signal())).rejects.toMatchObject({ kind: "query" })
    }
    expect(fetch).not.toHaveBeenCalled()
  })

  it("rejects observation HTTP errors, malformed rows, and mismatched assessment bindings", async () => {
    const fetch = vi.fn()
      .mockResolvedValueOnce(Response.json({ error: "C:/private/records.db" }, { status: 503 }))
      .mockResolvedValueOnce(Response.json(observationPage(firstAssessment, [observationRow({ http_status: 600 })])))
      .mockResolvedValueOnce(Response.json(observationPage(secondAssessment)))
      .mockResolvedValueOnce(Response.json({ ...observationPage(), revision: 8 }))
    vi.stubGlobal("fetch", fetch)
    const api = createDashboardClient(base)
    await expect(api.observations(firstAssessment, observationQuery, signal())).rejects.toMatchObject({
      kind: "http", message: expect.not.stringContaining("records.db"),
    })
    for (let failure = 0; failure < 3; failure++) {
      await expect(api.observations(firstAssessment, observationQuery, signal())).rejects.toMatchObject({ kind: "invalid" })
    }
  })

  it("loads a scoped audit page with exact allowlisted query params", async () => {
    const rows = [auditEvent({ allowed: null })]
    const fetch = vi.fn().mockResolvedValue(Response.json(auditPage(firstAssessment, rows, 2, 5, 6)))
    vi.stubGlobal("fetch", fetch)
    const filters = { kind: "hostname_import", decision: "unrecorded", reason: "outside_parent_domain",
      from: "2026-06-01T00:00:00Z", to: "2026-06-03T00:00:00Z" } as const
    await expect(createDashboardClient(base).audit(firstAssessment, {
      ...filters, page: 2, page_size: 5, direction: "asc",
    }, signal())).resolves.toMatchObject({ items: rows, revision: 2 })
    const [address, request] = fetch.mock.calls[0]
    const url = new URL(address)
    expect(url.pathname).toBe(`/api/assessments/${firstAssessment.assessment_id}/audit`)
    expect(Object.fromEntries(url.searchParams)).toEqual({
      ...filters, revision: "2", page: "2", page_size: "5", sort: "occurred_at", direction: "asc",
    })
    expect(request).toMatchObject({ method: "GET", credentials: "omit", redirect: "error" })
  })

  it("rejects audit errors and mismatched scope context and suppresses unsupported raw codes", async () => {
    const raw = "C:/private/records.db"
    const fetch = vi.fn()
      .mockResolvedValueOnce(Response.json({ detail: raw }, { status: 503 }))
      .mockResolvedValueOnce(Response.json({ ...auditPage(), revision: 7 }))
      .mockResolvedValueOnce(Response.json(auditPage(secondAssessment)))
      .mockResolvedValueOnce(Response.json({ ...auditPage(), items: [{ ...auditEvent(), reason: raw, kind: "" }] }))
    vi.stubGlobal("fetch", fetch)
    const api = createDashboardClient(base)
    await expect(api.audit(firstAssessment, auditQuery, signal())).rejects.toMatchObject({
      kind: "http", message: expect.not.stringContaining(raw),
    })
    await expect(api.audit(firstAssessment, auditQuery, signal())).rejects.toMatchObject({ kind: "invalid" })
    await expect(api.audit(firstAssessment, auditQuery, signal())).rejects.toMatchObject({ kind: "invalid" })
    await expect(api.audit(firstAssessment, auditQuery, signal())).resolves.toMatchObject({
      items: [{ allowed: false, reason: "unrecognized", kind: "unrecognized" }],
    })
  })

  it.each(["https://192.0.2.1:8765", "http://127.0.0.1:8765@host.test", "http://127.0.0.1:8765/path", "http://127.0.0.1:99999"])(
    "rejects invalid API base %s without making a request", async (unsafeBase) => {
      const fetch = vi.fn()
      vi.stubGlobal("fetch", fetch)
      await expect(createDashboardClient(unsafeBase).assessments(signal())).rejects.toMatchObject({ kind: "configuration" })
      expect(fetch).not.toHaveBeenCalled()
    },
  )
})
