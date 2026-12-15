# Event monitoring architecture

The monitoring endpoint uses the existing IPv4 loopback middleware, read-only SQLite connection and query authorizer. Assessment rows are bound to their pinned scope revision. The projection reads explicit audit and batch fields and attaches only typed identifiers. Rule metadata supplies fixed descriptions and actions. The browser renders those strings as text.

Activity and derived notifications share stable source references. They remain separately identifiable. The projection runs on demand, with no database mutation, replay checkpoint, migration or worker. An approval warning uses the recorded deadline as its displayed reference date.

The current database condition comes from the existing dashboard readiness check. Browser-observed reporting outcomes stay in bounded tab-local history. They are neither SQLite audit records nor reconstructed CLI activity.
