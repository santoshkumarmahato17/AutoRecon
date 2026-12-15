import { expect, test } from "@playwright/test"
import { analyticsFixture, comparisonFixture } from "../src/test/advancedFixtures"
import { assessmentPage, firstAssessment, secondAssessment } from "../src/test/apiFixtures"

for (const width of [390, 1440]) {
  test(`advanced analytics and historical evidence fit a ${width}px viewport`, async ({ page }, info) => {
    await page.setViewportSize({ width, height: 900 })
    const outbound: string[] = []
    await page.route("**/*", async (route) => {
      const url = new URL(route.request().url())
      if (url.origin === "http://127.0.0.1:4173") return route.continue()
      if (url.origin === "http://127.0.0.1:8765" && route.request().method() === "GET") {
        const headers = { "Access-Control-Allow-Origin": "http://127.0.0.1:4173" }
        if (url.pathname === "/api/assessments") return route.fulfill({ headers, json: assessmentPage() })
        if (url.pathname.endsWith("/analytics")) return route.fulfill({ headers, json: analyticsFixture(url) })
        if (url.pathname.endsWith("/comparison")) return route.fulfill({ headers, json: comparisonFixture(url) })
      }
      outbound.push(url.href)
      return route.abort()
    })
    const query = `overviewAssessment=${firstAssessment.assessment_id}`
    const verifyFit = async () => expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width + 1)
    await page.goto(`/analytics?${query}&analytics=advanced`)
    await expect(page.getByRole("heading", { name: "Advanced analytics" })).toBeVisible()
    await expect(page.getByRole("table", { name: "Recorded evidence age" })).toBeVisible()
    await page.getByLabel("From date (UTC)").fill("2026-06-01")
    await page.getByRole("button", { name: "Apply analytics filters" }).click()
    await expect(page.getByRole("heading", { name: "Evidence freshness" })).toBeVisible()
    await page.getByLabel("Trend series").selectOption("quality")
    await page.getByText("View trend values").click()
    await expect(page.getByRole("table", { name: "Import quality rates" })).toBeVisible()
    await verifyFit()
    if (process.env.PLAYWRIGHT_CAPTURE === "1") await page.screenshot({ path: info.outputPath("analytics.png"), fullPage: true })

    await page.goto(`/compare?${query}&comparison=historical`)
    await page.getByLabel("Comparison assessment").selectOption(secondAssessment.assessment_id)
    await expect(page.getByText(/pinned scope rules differ/i)).toBeVisible()
    const table = page.getByRole("table", { name: "Historical evidence differences" })
    await table.getByRole("button", { name: "portal.example.test" }).click()
    await expect(page.getByRole("link", { name: "http:2" })).toHaveAttribute("href", new RegExp(secondAssessment.assessment_id))
    await page.getByRole("button", { name: "Close details" }).click()
    await page.getByLabel("From date (UTC)").fill("2024-01-01")
    await page.getByLabel("To date (UTC)").fill("2025-01-01")
    const apply = page.getByRole("button", { name: "Apply comparison filters" })
    await apply.click()
    await expect(page.getByRole("alert")).toContainText("up to 366 days")
    await page.getByLabel("To date (UTC)").fill("2024-12-31")
    const request = page.waitForRequest((item) => {
      const url = new URL(item.url())
      return url.pathname.endsWith("/comparison") && url.searchParams.get("start") === "2024-01-01"
        && url.searchParams.get("end") === "2024-12-31"
    })
    await apply.click()
    await request
    await expect(page.getByRole("alert")).toHaveCount(0)
    await verifyFit()
    if (process.env.PLAYWRIGHT_CAPTURE === "1") await page.screenshot({ path: info.outputPath("comparison.png"), fullPage: true })
    expect(outbound).toEqual([])
  })
}
