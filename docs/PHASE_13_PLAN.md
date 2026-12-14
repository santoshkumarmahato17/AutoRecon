# Phase 13 plan

The Phase 12 graph builds links in the browser from a 75-record sample. Reuse the dashboard read transaction, evidence union, approved domain rules, the assessment selector, and the existing graph canvas. Move asset extraction and provenance to a shared server-side projection that also provides inventory and history.

The HTTP importer consumes reported addresses for offline validation. Its observation table retains the host, origin, outcome, and sanitized metadata. The audit table retains reason codes. Neither table retains the address-to-host pair required to draw that edge. Explicit IP targets remain available as assets when persisted in port or directory evidence. Review `scope_review.py`, `directory_observations.py`, `import_history.py`, and the Phase 12 audit for the source contracts.
