# Phase 16B plan

Phase 16 already projects retained scoped audit, batch and approval records. CLI maintenance results and rolled-back imports cannot be reconstructed from that store. Add an opt-in local SQLite operational journal, independent of assessment backups, restores and transaction rollback. CLI commands append fixed-code outcomes. The dashboard opens the journal read-only and merges the bounded projection with the existing feed.

Persist notification review and resolution as ordered audit entries in the journal. The CLI validates the projected identifier and checks the recorded assessment owner for scoped entries. Global entries require explicit local operator acknowledgement. Browser-only report outcomes remain tab-local because the dashboard has no write path.

Verify rollback boundaries, source binding, operation and journal failure separation, lifecycle transitions, merged pagination, legacy readers, performance and full regression suites before reporting completion.
