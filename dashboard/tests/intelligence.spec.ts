import { expect, test } from "@playwright/test"
import { assessmentPage, firstAssessment, secondAssessment } from "../src/test/apiFixtures"
import { assetResponse } from "../src/test/assetFixtures"

const timestamp = "2026-06-01T13:00:00Z"
const host = "gateway.example.test"
const origin = `https://${host}:443`
const batch = "aaaaaaaa-0000-4000-8000-000000000001"
const rows = [
  { id: "hostname-1", kind: "hostname", normalized: host },
  { id: "http-1", kind: "http", normalized: origin, origin, status: 403 },
  { id: "port-1", kind: "port", normalized: host, port: 443, state: "open" },
  { id: "directory-1", kind: "directory", normalized: "/docs", origin, status: 200 },
].map((row) => ({ hostname: host, original: null, source: "inventory", batch_id: batch, timestamp, ...row }))

for (const width of [390, 1440]) {
  test(`intelligence routes and evidence interactions fit ${width}px`, async ({ page }, testInfo) => {
    await page.setViewportSize({ width, height: 900 })
    const outbound: string[] = []
    await page.route("**/*", async (route) => {
      const url = new URL(route.request().url())
      if (url.origin === "http://127.0.0.1:4173") return route.continue()
      if (url.origin !== "http://127.0.0.1:8765" || route.request().method() !== "GET") {
        outbound.push(url.href)
        return route.abort()
      }
      const headers = { "Access-Control-Allow-Origin": "http://127.0.0.1:4173" }
      if (url.pathname === "/api/assessments") return route.fulfill({ headers, json: assessmentPage() })
      if (url.pathname === "/api/system/health") return route.fulfill({ headers, json: {
        status: "ok", schema_version: 1, size_bytes: 122880, api_version: "0.1.0", integrity: null,
        counts: { assessments: 2, hostnames: 1, http: 1, ports: 1, directories: 1, batches: 1 },
      } })
      const assessment = url.pathname.includes(secondAssessment.assessment_id) ? secondAssessment : firstAssessment
      const common = { assessment_id: assessment.assessment_id, revision: assessment.revision }
      const empty = assessment === secondAssessment
      if (url.pathname.includes("/assets")) return route.fulfill({ headers, json: assetResponse(url, assessment, host, origin) })
      if (url.pathname.endsWith("/evidence")) {
        const kind = url.searchParams.get("kind")
        const items = empty ? [] : rows.filter((row) => !kind || kind === "all" || kind === row.kind)
        return route.fulfill({ headers, json: {
          ...common, items, total: items.length, page: 1,
          page_size: Number(url.searchParams.get("page_size")),
        } })
      }
      if (url.pathname.startsWith("/api/intelligence/")) {
        const collected = empty ? 0 : 1
        return route.fulfill({ headers, json: {
          ...common, state: "completed",
          counts: {
            hostnames: collected, http: collected, ports: collected, directories: collected,
            batches: collected, accepted: collected * 4, rejected: collected * 2, duplicates: 0, invalid: 0,
          },
          assessments: { total: 2, active: 0, completed: 2, cancelled: 0, archived: 0, unknown: 0 },
          http_status: { "4xx": collected }, port_states: { open: collected }, directory_status: { "2xx": collected },
          activity: empty ? [] : [{ date: "2026-06-01", imports: 1, evidence: 4 }],
          timeline: empty ? [] : [{ id: "batch-1", timestamp, category: "import_batch",
            outcome: "allowed", reason: "accepted", batch_id: batch }],
          approved_domains: empty ? [] : [{ name: "example.test", include_subdomains: true }],
          created_at: timestamp, latest_activity: timestamp,
        } })
      }
      outbound.push(url.pathname)
      return route.abort()
    })
    const query = `?overviewAssessment=${firstAssessment.assessment_id}`
    async function fit() {
      const actual = await page.evaluate(() => document.documentElement.scrollWidth)
      expect(actual).toBeLessThanOrEqual(width + 1)
    }
    async function capture(name: string) {
      if (process.env.PLAYWRIGHT_CAPTURE === "1") {
        await page.screenshot({ path: testInfo.outputPath(`${name}.png`), fullPage: true })
      }
    }

    await page.goto(`/intelligence${query}`)
    await expect(page.getByRole("heading", { name: "Evidence distribution" })).toBeVisible()
    await expect(page.getByText("Pinned scope revision 2")).toBeVisible()
    await fit()
    await capture("intelligence")

    await page.goto(`/workflow${query}`)
    await page.getByRole("button", { name: /Report generation/ }).click()
    await expect(page.getByRole("heading", { name: "Report generation" })).toBeVisible()
    await expect(page.getByText("Status unavailable — insufficient recorded evidence.", { exact: true }).last()).toBeVisible()
    await page.getByRole("button", { name: "Close details" }).click()
    await fit()
    await capture("workflow")

    await page.goto(`/assets${query}`)
    await expect(page.getByRole("button", { name: `Hostname: ${host}` })).toBeVisible()
    await page.getByLabel("Entity type").selectOption("directory")
    await page.getByRole("button", { name: "Apply asset filters" }).click()
    const path = page.getByRole("button", { name: `Directory: ${origin}/Docs` })
    await path.focus()
    await page.keyboard.press("Enter")
    await expect(page.getByText("Related sampled observations")).toBeVisible()
    await page.getByRole("button", { name: "Close details" }).click()
    await page.getByRole("button", { name: "Fit graph" }).click()
    const download = page.waitForEvent("download")
    await page.getByRole("button", { name: "Export SVG" }).click()
    expect((await download).suggestedFilename()).toBe("autorecon-assets.svg")
    await page.getByRole("button", { name: "Reset graph" }).click()
    await page.getByRole("button", { name: "Show all assets" }).click()
    await expect(page.locator(".intel-graph-layout polyline")).toHaveCount(4)
    await fit()
    await capture("assets")

    await page.goto(`/analytics${query}`)
    await expect(page.getByRole("heading", { name: "High rejection share" })).toBeVisible()
    await fit()
    await page.goto(`/timeline${query}`)
    await expect(page.getByText(/Batch aaaaaaaa/)).toBeVisible()
    await page.getByLabel("From date").fill("2026-06-02")
    await expect(page.getByText("No recorded activity matches this view.")).toBeVisible()
    await fit()

    await page.goto(`/evidence${query}`)
    await page.getByLabel("Evidence type").selectOption("directory")
    await page.getByRole("button", { name: "Apply filters" }).click()
    await page.getByRole("button", { name: "/docs", exact: true }).click()
    await expect(page.getByText("Accepted for import")).toBeVisible()
    await page.getByRole("button", { name: "Close details" }).click()
    await fit()

    await page.goto(`/compare${query}`)
    await page.getByLabel("Comparison assessment").selectOption(secondAssessment.assessment_id)
    await expect(page.getByRole("heading", { name: "Sampled observation differences" })).toBeVisible()
    await fit()
    await page.goto("/system")
    await expect(page.getByText("SQLite schema version", { exact: true })).toBeVisible()
    await fit()
    expect(outbound).toEqual([])
  })
}
