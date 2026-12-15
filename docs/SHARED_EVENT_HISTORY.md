# Shared operational event history

Set the same AUTORECON_EVENT_DB environment value in the CLI and dashboard API terminals. Choose a dedicated local SQLite file in an existing directory. The CLI initializes the journal on the first recorded operation. The dashboard API also accepts --event-db as an override, and opens that file read-only.

The journal records start and outcome entries for database backup, restore, migration and verification, authorized evidence imports, CLI report generation, report verification, startup and configuration validation. The explicit CLI tool check can record optional-tool warnings. An authorized offline tool normalization records its operation outside dry run. Entry IDs use the attempt and outcome. An identical import retry records that it reused a retained batch. It does not publish another import success.

After an evidence transaction has rolled back, the CLI records a rollback entry independently. A failure before a transaction starts has no rollback entry. An interrupted process can leave a start without a terminal event. The main operation and journal cannot commit atomically together. A journal failure emits a fixed warning and preserves the main operation's result.

Installation-wide events share the configured journal. Database operations use a digest of the resolved evidence database location. Scoped operations also require a matching assessment. Moving the assessment file creates a new location binding. Browser report outcomes stay in the original tab. CLI errors before command handling and dashboard startup failures are outside the shared journal.
