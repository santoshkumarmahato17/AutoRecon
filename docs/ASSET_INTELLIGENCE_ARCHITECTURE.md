# Asset intelligence architecture

Keep one GET-only assessment projection behind the existing loopback guard and SQLite authorizer. Reuse pinned evidence queries and their source and date filters. Derive stable asset IDs from canonical type and value. Attach safe evidence record IDs, sources, timestamps, and recorded batch IDs to relationships. Derive domain membership from the exact pinned rule, including its subdomain flag.

Page the derived inventory and bound the evidence window, relationship previews, and graph rendering. Compare stable IDs only for two explicitly selected assessments and surface any truncated history. Render and export graph labels as text. Keep storage and imports on their current interfaces.
