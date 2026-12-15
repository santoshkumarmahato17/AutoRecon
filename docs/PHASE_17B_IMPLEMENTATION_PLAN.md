# Phase 17B implementation plan

Phase 17 already reads local captures and normalizes them for the scoped evidence importers. Phase 16B records authorized offline operations and import outcomes in an optional SQLite journal. The dashboard only reads operational state.

The Phase 17B offline increment adds a target preflight to the existing tool-evidence CLI. It verifies explicit acknowledgement, the active approval, the pinned revision, and each supplied target. HTTPX intake also requires previously accepted hostnames. It rechecks the approval and binding before reporting success.

The preflight has no capture input, executable configuration, argument generation, or process controls. It performs a local read-only check and leaves evidence and the optional journal untouched. The next offline step uses the existing normalization dry run and importer controls.

Verification covers approval expiry, scope membership, target parsing and count limits, retained hostname checks, changed scope, and subprocess and network isolation. Live execution and its lifecycle remain outside this delivery.
