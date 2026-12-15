---
description: Run an exhaustive UI, API, and CLI boundary audit for AutoRecon without modifying source code.
---

Perform an exhaustive boundary and edge-case walkthrough of AutoRecon in this workspace. Do not modify any application source code unless I explicitly approve a fix—focus strictly on testing, breaking, and reporting bugs.

### 1. Setup & Discovery

- Inspect the codebase to map out all dashboard routes, API endpoints, forms, CLI commands, and input boundaries.
- Use disposable test evidence/fixtures so production or local scan data remains untouched.
- Start the local development server and open the running app in the built-in browser (fall back to Playwright with local Edge/Chromium if unavailable).

### 2. Boundary & Edge-Case Testing (Walk the Boundaries)

Systematically test every dashboard route, API endpoint, and CLI flag against these failure conditions:

- **Empty & Null States:** Blank forms, missing required fields, empty payloads, and missing CLI arguments.
- **Extreme Lengths & Sizes:** 0 characters, 1 character, max-length + 1, massive text blocks (10,000+ chars), and oversized scan/evidence imports.
- **Numeric, UUID & Date Limits:** `0`, `-1`, decimals, `MAX_SAFE_INTEGER`, `NaN`, uppercase vs. lowercase UUIDs, malformed UUIDs, past/future dates, leap years, and invalid date formats (`YYYY-MM-DD` boundaries).
- **Navigation & State Boundaries:** Manipulate URL parameters/IDs, double-click submit buttons rapidly, and use browser back/forward mid-flow.
- **Network & Regression Checks:** Monitor console logs, uncaught exceptions, 4xx/5xx network responses, and unhandled promise rejections, then run the existing Python, dashboard unit, Playwright, TypeScript, and build checks.

### 3. Deliverable (`walkthrough.md`)

Compile all findings into a structured `walkthrough.md` artifact containing:

- **Coverage Matrix:** Every dashboard route, API endpoint, and CLI case tested.
- **Bug Report:** Severity (Critical / High / Medium / Low), exact reproduction steps, expected vs. actual behavior, and console/network error logs.
- **Root Cause & Fix Plan:** File paths, line numbers, and proposed fixes for each bug discovered.
