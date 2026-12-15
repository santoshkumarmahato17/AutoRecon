# Notification Center

Open **Notification Center** from the dashboard navigation. The shared assessment selector narrows the view to one pinned revision. With the selector cleared, the page shows eligible records across the configured local database.

- **Notifications** shows derived assessment and evidence entries. The summary cards count the matching retained window. Open a title to see its severity, source reference, rule, related assessment and review action.
- **Event timeline** adds retained audit and operational batch records. The row type distinguishes those source records from derived notifications. Dates are UTC. Approval alerts display the recorded deadline.
- **Reports in this tab** shows recent generated dashboard exports and observed generation or verification failures. Transfer between tabs, CLI reporting history and local filenames are outside the monitoring view.
- A database readiness warning means the dashboard could not open the configured database. System Health provides current details. A ready connection is independent of an explicit SQLite integrity verification.

Use **Apply event filters** to submit search, severity, category, source, status, UTC dates and sort order together. Search matches displayed rule text and safe source identifiers. **Clear filters** restores the current assessment and default sort. Date and assessment filters narrow the source snapshot before the server applies the cap. Summary and pagination reflect that bounded window.

Retained notifications initially display **New**. An approval notification becomes **Expired** after its recorded deadline. **Reviewed** and **Resolved** are displayed from the optional trusted CLI journal. Use the ID in the details panel with the [notification lifecycle commands](NOTIFICATION_LIFECYCLE.md). A closed assessment no longer has an active approval warning.
