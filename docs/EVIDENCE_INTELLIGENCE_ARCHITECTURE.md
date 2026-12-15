# Evidence intelligence architecture

Reports capture selected assessment projections inside a single read-only SQLite snapshot. Comparison resolves two pinned bindings inside that snapshot. Existing evidence and analytics functions supply canonical observations, safe provenance, assets and deterministic quality rules. Every requested section declares its review window. Renderers consume the completed snapshot after the database closes.

The dashboard sends validated parameters and receives a report preview and downloadable bytes. It does not require an output directory. Artifact digests and a canonical snapshot digest support consistency verification. Browser history tracks generated reports for the current session. The CLI continues to own persistent legacy report bundles and filesystem verification.
