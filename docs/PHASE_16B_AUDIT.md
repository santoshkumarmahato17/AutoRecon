# Phase 16B audit

The Phase 16 assessment, batch, approval and tab-local report projections remain in use. An optional CLI-written SQLite journal adds database backup, restore, migration and verification, evidence import outcomes, CLI report outcomes, startup and configuration failures, and optional-tool check warnings. No migration is applied to the assessment database.

The journal creates its version 1 tables transactionally. Terminal evidence events occur after the import transaction returns or raises. A deliberate rollback for batch replay is recorded as a reuse, while a failed import produces a rollback event only after SQLite confirms the rollback. Journal failure is reported separately. The CLI never promotes an uncommitted result.

The GET-only feed uses the existing pinned assessment selection and adds operational events and lifecycle audit entries. A journal reader uses SQLite read-only mode, query-only mode, closed SQL templates and bound values. The API returns safe operation codes and messages, never a journal path, a database location digest, raw output, or an exception summary copied from user input.

Owner-checked CLI commands persist New → Reviewed → Resolved as audit entries. A known approval deadline determines Expired. Review does not rewrite the original event or change evidence. Browser-observed report results remain in their tab. A write failure or process exit can leave an unpaired start record, and errors before CLI handling cannot be recorded. No automatic integrity check, background tool monitor, or journal retention process is introduced.

## Performance

A disposable Windows fixture held 10,000 shared operation entries plus the prior synthetic assessment history. Over 20 direct projection calls, the median was 29.58 ms and the slowest call was 42.75 ms. Calls opened both snapshots and returned a 25-row timeline page from a 531-row matching window. The source cap activated. Both SQLite files retained their SHA-256 digests.

The local Edge preview rendered a database verification event written by the real CLI using a disposable assessment and journal. The preview sent no external requests. The journal schema rollback, import replay, transaction rollback, file redaction, scoped and global read filters, failed journal writes, and invalid lifecycle transition cases passed. See the [Phase 17 verification](PHASE_17_AUDIT.md#verification) for the combined regression counts.
