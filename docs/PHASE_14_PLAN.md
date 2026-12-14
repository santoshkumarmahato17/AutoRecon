# Phase 14 plan

Extend Analytics and Compare Assessments in the Phase 12 dashboard. Reuse its selector, charts, localhost transport and SQLite read transactions. Phase 13 provides canonical asset and relationship identifiers, scoped observation windows and evidence links. Preserve its graph and historical comparison views.

The SQLite schema retains accepted observations, audit reason codes, pinned revisions and optional batch summaries. Legacy databases lack some batch and lifecycle fields. Historical analysis will use recorded UTC dates and separate bounded record examples from aggregate counts. No migration is planned.
