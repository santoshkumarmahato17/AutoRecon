# Analytics architecture

Analytics and historical comparison use assessment-scoped GET projections. They share the existing validated evidence, scope and import-history reads. Group daily counts in UTC. Derive freshness and analyst review rules from stored values. Report completeness limits, redacted values and unavailable evidence explicitly.

Resolve both comparison bindings in one read transaction. Use canonical asset and observation identities and compare reported states. Treat a one-sided observation as presence on one side of a recorded dataset. Surface discrepancies in approved scope before interpreting differences.
