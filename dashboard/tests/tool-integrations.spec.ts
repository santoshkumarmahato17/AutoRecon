import { expect, test } from "@playwright/test"
import { assessmentPage } from "../src/test/apiFixtures"

test("tool integrations lists offline profiles through GET on mobile", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  const other: string[] = []
  await page.route("**/*", (route) => {
    const url = new URL(route.request().url())
    if (url.origin === "http://127.0.0.1:4173") return route.continue()
    if (url.origin === "http://127.0.0.1:8765" && route.request().method() === "GET") {
      const headers = { "Access-Control-Allow-Origin": "http://127.0.0.1:4173" }
      if (url.pathname === "/api/assessments") return route.fulfill({ headers, json: assessmentPage() })
      if (url.pathname === "/api/tool-integrations") return route.fulfill({ headers, json: [
        { id: "nmap", name: "Nmap", input_format: "Structured XML", candidate_found: true },
        { id: "subfinder", name: "Subfinder", input_format: "Hostname text", candidate_found: false },
        { id: "httpx", name: "ProjectDiscovery HTTPX", input_format: "JSON Lines", candidate_found: false },
      ] })
    }
    other.push(url.href)
    return route.abort()
  })
  await page.goto("/tool-integrations")
  const table = page.getByRole("table", { name: "Supported offline adapters" })
  await expect(table.getByRole("row", { name: /Nmap/ })).toContainText("Candidate found")
  await expect(table.getByRole("row", { name: /HTTPX/ })).toContainText("Candidate unavailable")
  await expect(page.getByRole("link", { name: "View evidence operation history" })).toHaveAttribute("href", "/notifications")
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(391)
  expect(other).toEqual([])
})
