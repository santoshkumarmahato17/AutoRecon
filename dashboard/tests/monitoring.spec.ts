import { expect, test } from "@playwright/test"
import { assessmentPage, firstAssessment } from "../src/test/apiFixtures"
import { monitoringPage } from "../src/test/monitoringFixtures"

test("notification details, timeline ordering and filters fit a phone viewport", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  const outbound: string[] = []
  await page.route("**/*", (route) => {
    const url = new URL(route.request().url())
    if (url.origin === "http://127.0.0.1:4173") return route.continue()
    if (url.origin === "http://127.0.0.1:8765" && route.request().method() === "GET") {
      const headers = { "Access-Control-Allow-Origin": "http://127.0.0.1:4173" }
      if (url.pathname === "/api/assessments") return route.fulfill({ headers, json: assessmentPage() })
      if (url.pathname === "/api/events") return route.fulfill({ headers, json: monitoringPage(url) })
    }
    outbound.push(url.origin)
    return route.abort()
  })
  await page.goto(`/notifications?overviewAssessment=${firstAssessment.assessment_id}`)
  await expect(page.getByRole("heading", { name: "Notification Center" })).toBeVisible()
  await page.getByRole("button", { name: "Import rejection threshold reached" }).click()
  const details = page.getByRole("dialog", { name: /Import rejection threshold reached/ })
  await expect(details.getByRole("link", { name: "Open import batch evidence" })).toBeVisible()
  await page.keyboard.press("Escape")
  await expect(details).toHaveCount(0)
  await page.getByRole("button", { name: "Event timeline" }).click()
  await page.getByLabel("Sort order").selectOption("oldest")
  await page.getByRole("button", { name: "Apply event filters" }).click()
  const list = page.locator(".monitoring-list").first()
  await expect(list.getByRole("listitem").first()).toContainText("Retained event 17")
  await expect(list.getByRole("listitem").first()).toContainText("Operational")
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(391)
  expect(outbound).toEqual([])
})
