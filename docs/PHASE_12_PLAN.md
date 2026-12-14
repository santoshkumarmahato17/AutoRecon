# Phase 12 implementation plan

The existing Vite React shell, assessment selector, Recharts, read-only FastAPI endpoints,
and dashboard CSV exports form the base. Schema version 1 adds assessment lifecycle,
port and directory observations, and import batches. The existing CLI report generator
produces local bundles. It leaves no report execution history in SQLite.

1. Add bounded, assessment-scoped read projections through the existing dashboard connection guard.
2. Add intelligence overview, workflow, assets, analytics, evidence explorer, timeline,
   comparison, and health routes to the current shell.
3. Verify synthetic fixtures, assessment isolation, read-only behavior, responsiveness,
   and legacy route compatibility. Keep release verification and local artifacts separate.

Phase 12 presents supplied evidence and audit data. Available timestamps must come from
the stored records. Unknown workflow status stays unavailable.
