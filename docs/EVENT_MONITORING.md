# Event monitoring

The Notification Center makes periodic read-only requests from a visible page. It schedules the next refresh after the previous request settles. The client aborts outstanding requests when filters or views change or the page is left, uses the existing eight-second request timeout, and suspends its timer when the tab is hidden. Manual refresh and retry use the same endpoint. The last successful check timestamp stays visible after a failed refresh.

SQLite audit, batch and approval sources each have a newest-first source cap of 500 records. The API returns at most 100 rows per page and reports truncation. An explicit date range supports up to 366 inclusive UTC calendar dates. Changing sort order reverses presentation within the retained source window. The engine does not claim an exhaustive historical total or exactly-once delivery.

Phase 16 has no scheduler, background worker, job queue, webhooks, email or notification retention table. The timeline reads sources that exist in the configured database. Schema versions without batch provenance still display audit and approval records. Malformed scoped records are excluded and counted where detected.

With the optional [shared event journal](SHARED_EVENT_HISTORY.md), the timeline also includes CLI maintenance, report, import and lifecycle events. The dashboard shows a failed refresh, incompatible database, missing batch link or tab-local report failure when it can observe that condition.
