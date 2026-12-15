# Phase 17 audit

Phase 16B's shared history and notification lifecycle are the operational base. The Phase 17 offline implementation adds bounded Nmap XML, Subfinder hostname and ProjectDiscovery HTTPX JSON Lines normalization. A configured journal captures authorized normalization attempts. The CLI never treats normalization as an evidence commit. The imported-output regression passes through the original evidence importer.

The Tool Integrations dashboard route lists adapter formats and local PATH candidates. The read-only API executes no tools and does not disclose paths. None of the three tool candidates was found in the workspace's PATH during the smoke check. Normalization was verified on supplied fixtures and does not require those installations.

The parser requires an active pinned assessment, authorized acknowledgement, a recorded capture timestamp, bounded UTF-8 input and supported output. It revalidates scope after normalization. HTTP output requires a previously accepted hostname and explicit address evidence. Redirect records are outside that profile. Subfinder discoveries never change scope. The evidence database schema stays unchanged.

## Status

Phase 17 is partial. The offline adapters and read-only readiness view are implemented. Live Nmap, Subfinder and HTTPX orchestration, process cancellation and timeouts, attempt state machines for execution, autonomous collection, and runtime version verification are outside this delivery. The normalized file digest is a provenance reference. Validation and commit outcomes are retained by the existing importers and optional operation journal.

Use the [offline adapter guide](EXTERNAL_TOOL_INTEGRATION.md) for exact CLI examples. Use [tool security model](TOOL_SECURITY_MODEL.md) for trust boundaries.

## Verification

| Check | Windows result |
| --- | --- |
| Python with the production Edge smoke enabled | 400 passed |
| Dashboard unit tests | 89 passed across 13 files |
| Playwright in Edge | 9 passed |
| TypeScript and Vite production build | Passed |
| Ruff lint and formatting, pip dependency check | Passed |
| Disposable database integrity and manual CLI smoke | Passed |
| Local live preview | All three adapter profiles and the real database verification journal entry rendered at 390 px. No external requests. |

The earlier Phase 16 baseline passed 390 Python tests, 88 dashboard unit tests and 8 Playwright tests. The Windows run reported the existing Starlette test-client deprecation and Node terminal color warnings. Git whitespace checks passed. Changes remain on phase-10-assessment-reporting with no commit or push from this implementation.
