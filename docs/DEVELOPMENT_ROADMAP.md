# AutoRecon development roadmap

The original roadmap consists of 12 phases numbered 0 through 11. Phase names preserve the original plan. A planned milestone identifies a requirement, and its status records whether the workspace implements it.

| Phase | Original milestone | Workspace status |
|---|---|---|
| 0 | Documentation and architecture | Recovered from the original briefs and current workspace. Open decisions are recorded. |
| 1 | Environment and project setup | Implemented. Published as commit `417f4ee`. |
| 2 | CLI and configuration | Implemented in the workspace and tested on Windows. |
| 3 | Target validation and authorization | Offline scope revisions, evidence review, and audit implemented. Live DNS and transport enforcement remain pending. |
| 4 | Subdomain enumeration | Partial. Scope-checked import of supplied hostname records is implemented. Automated discovery is unavailable. |
| 5 | Live host detection | Partial. Scope-checked import of supplied HTTP observations is implemented. Live probing is unavailable. |
| 6 | Port scanning | Offline import of supplied TCP port observations. See the [Phase 6B audit](PHASE_6B_AUDIT.md). |
| 7 | Directory discovery | Offline import of supplied path observations. See the [Phase 7 audit](PHASE_7_AUDIT.md). |
| 8 | Multithreaded execution | Bounded, ordered processing for local evidence imports is implemented. See the [Phase 8 audit](PHASE_8_AUDIT.md). |
| 9 | Database and scan history | Local database management and assessment history. See the [Phase 9 audit](PHASE_9_AUDIT.md) for implementation and verification status. |
| 10 | Reporting system | Offline assessment exports in JSON, CSV, HTML, and PDF. See the [Phase 10 audit](PHASE_10_AUDIT.md). |
| 11 | Testing and GitHub release | Local release candidate preparation and verification. See the [Phase 11 audit](PHASE_11_AUDIT.md). |
| 12 | Intelligence and visualization | Read-only intelligence dashboard and evidence views. See the [Phase 12 audit](PHASE_12_AUDIT.md). |
| 13 | Asset intelligence | Scoped asset inventory, graph, and relationship history. See the [Phase 13 audit](PHASE_13_AUDIT.md). |
| 14 | Historical analytics | Advanced trends, freshness, quality rules and comparison. See the [Phase 14 audit](PHASE_14_AUDIT.md). |
| 15 | Evidence intelligence and advanced reporting | Dashboard report builder, bounded snapshots, artifact export and verification. See the [Phase 15 audit](PHASE_15_AUDIT.md). |

The [security requirements](SECURITY.md) and [testing plan](TESTING.md) record the Phase 3 design and its offline acceptance checks.
## Phase 16 — Notification Center and event monitoring

Project retained assessment events and import quality into a local read-only notification feed and timeline. Surface current database readiness and browser-observed reporting outcomes. The [Phase 16 tasks](PHASE_16_TASKS.md) and [monitoring limitations](EVENT_MONITORING.md) describe the supported scope.
## Phase 16B and Phase 17

Phase 16B adds shared CLI outcomes and trusted notification lifecycle transitions. The Phase 17 offline milestone adds capture normalization and adapter readiness. [Phase 16B plan](PHASE_16B_PLAN.md) · [Phase 17 plan](PHASE_17_IMPLEMENTATION_PLAN.md)

Phase 17B adds offline evidence target preflight. Live execution remains incomplete. [Phase 17B plan](PHASE_17B_IMPLEMENTATION_PLAN.md)
