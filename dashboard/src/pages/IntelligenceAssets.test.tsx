import { fireEvent, render, screen, within } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"
import { firstAssessment, secondAssessment } from "../test/apiFixtures"
import type { IntelligenceEvidence } from "../services/intelligenceEvidence"
import { AssetGraph } from "./AssetGraph"
import { EvidenceExplorer } from "./IntelligenceAssets"
import { assetResponse } from "../test/assetFixtures"

const host = "api.example.test"
const origin = `https://${host}`
const row: IntelligenceEvidence = {
  id: "17", kind: "directory", hostname: host, original: "/Docs",
  normalized: `${origin}/Docs`, source: "review", batch_id: null,
  timestamp: "2026-06-01T00:00:00Z", status: 403, state: "reported_forbidden", port: null, origin,
}

function api(total = 1) {
  const fetch = vi.fn(async (url: string) => {
    const location = new URL(url)
    const common = { assessment_id: firstAssessment.assessment_id, revision: firstAssessment.revision }
    return Response.json(location.pathname.endsWith("/evidence")
      ? { ...common, page: 1, page_size: Number(location.searchParams.get("page_size")),
          total: total > 1 ? 1 : total, items: total ? [row] : [] }
      : assetResponse(location, firstAssessment, host, origin))
  })
  vi.stubGlobal("fetch", fetch)
  return fetch
}

describe("intelligence evidence", () => {
  it("filters asset nodes and exposes keyboard-accessible details", async () => {
    api()
    render(<AssetGraph assessment={firstAssessment} refreshVersion={0} assessments={[firstAssessment]} />)
    await screen.findByRole("button", { name: `Hostname: ${host}` })
    fireEvent.change(screen.getByLabelText("Entity type"), { target: { value: "directory" } })
    fireEvent.click(screen.getByRole("button", { name: "Apply asset filters" }))
    const directory = await screen.findByRole("button", { name: `Directory: ${origin}/Docs` })
    expect(screen.queryByRole("button", { name: `Hostname: ${host}` })).toBeNull()
    fireEvent.click(directory)
    expect(await screen.findByText("Related sampled observations")).toBeVisible()
    expect(screen.getByText("review")).toBeVisible()
    fireEvent.click(screen.getByRole("button", { name: "Close details" }))
    fireEvent.click(screen.getByRole("button", { name: "Zoom in" }))
    expect(screen.getByText("125%")).toBeVisible()
    fireEvent.click(screen.getByRole("button", { name: "Reset graph" }))
    fireEvent.click(screen.getByRole("button", { name: "Show all assets" }))
    expect(await screen.findByRole("button", { name: `Hostname: ${host}` })).toBeVisible()
  })

  it("submits evidence filters and opens provenance details", async () => {
    const fetch = api()
    render(<EvidenceExplorer assessment={firstAssessment} refreshVersion={0} />)
    await screen.findByRole("table", { name: "Evidence records" })
    fireEvent.change(screen.getByLabelText("Evidence type"), { target: { value: "directory" } })
    fireEvent.change(screen.getByLabelText("HTTP status"), { target: { value: "403" } })
    fireEvent.click(screen.getByRole("button", { name: "Apply filters" }))
    const table = await screen.findByRole("table", { name: "Evidence records" })
    const url = new URL(String(fetch.mock.calls.at(-1)?.[0]))
    expect(url.searchParams.get("kind")).toBe("directory")
    expect(url.searchParams.get("status")).toBe("403")
    fireEvent.click(within(table).getByRole("button", { name: `${origin}/Docs` }))
    expect(screen.getByText("Accepted for import")).toBeVisible()
    expect(screen.getByText(firstAssessment.assessment_id)).toBeVisible()
  })

  it("compares selected asset history and links an attributable relationship example", async () => {
    api()
    render(<AssetGraph assessment={firstAssessment} refreshVersion={0} assessments={[firstAssessment, secondAssessment]} />)
    fireEvent.click(await screen.findByRole("button", { name: `Directory: ${origin}/Docs` }))
    fireEvent.change(await screen.findByLabelText("Compare with assessment"), { target: { value: secondAssessment.assessment_id } })
    expect(await screen.findByText("Recorded in both assessments.")).toBeVisible()
    fireEvent.click(screen.getByText("Selected assessment relationship differences"))
    expect(screen.getByRole("link", { name: "Supporting record" })).toHaveAttribute("href", expect.stringContaining("intelRecord=directory%3A1"))
  })
})
