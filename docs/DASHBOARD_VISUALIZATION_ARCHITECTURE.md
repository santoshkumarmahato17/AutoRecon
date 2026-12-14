# Dashboard visualization architecture

Reuse the Vite shell, URL-persisted assessment selector, guarded query hook, and Recharts.
Keep the existing local database and exact origin rules. New GET routes use the same
read-only SQLite connection, parameterized SQL, and explicit column authorizer. Schema
version 0 lacks lifecycle and batch information, which the new views disclose.

The intelligence snapshot includes exact aggregate counts and a bounded recent timeline.
The evidence route filters and paginates accepted observations. The asset view builds
relationships from its bounded evidence sample and approved domain matches. Comparisons
label differences as recorded evidence differences, with sample limits disclosed.
The system health route exposes connection compatibility and file size. Integrity
verification, migrations, restores and backups remain explicit CLI operations.

Client-only transforms derive workflow labels, visualization series, and deterministic insights.
No local filesystem paths, HTTP metadata payloads, or unrecognized audit reasons appear in
the new projections. No background dashboard execution states are inferred.
