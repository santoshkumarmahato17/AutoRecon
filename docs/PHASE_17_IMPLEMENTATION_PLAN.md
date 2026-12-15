# Phase 17 implementation plan

AutoRecon already checks the local version of optional tools through its explicit tool-check command. Phase 16B adds a CLI operation journal and a GET-only monitoring projection. The existing evidence importers remain responsible for saving scoped results and applying their original transaction and provenance rules.

1. Add adapters for existing Nmap XML, Subfinder text or JSON Lines, and ProjectDiscovery HTTPX JSON Lines.
2. Pin the current assessment and approval before reading and normalizing a bounded local file. Validate explicit input targets, reported targets, and HTTP scope evidence against the approved policy.
3. Provide an offline CLI that emits existing importer formats and reports the source digest. Retain safe operation outcomes through the shared journal when enabled.
4. Surface adapter readiness through a read-only dashboard route and verify local fixtures and the complete regression suite.

This phase covers supplied evidence only. Execution orchestration, active probing, cancellation of running tools, and live scope enforcement remain outside this implementation.
