# Relationship engine

The dashboard reuses the pinned evidence projection and hashes canonical asset type and value to form a stable asset identifier. Hosts and literal addresses are separate types. Each relationship includes the assessment and revision, its verification basis, one retained evidence row, bounded source labels, and its observed support count. The evidence row carries the timestamp and import batch when recorded.

Approved scope domains relate to matching accepted hostnames when the rule authorizes exact membership or descendants. Stored host or address evidence can support a reported URL or TCP port. Stored HTTP records attach to their reported URL by evidence ID. Validated directory paths attach to their origin. A redacted path remains available as an observation through its safe evidence projection, without creating a path asset.

The HTTP importer uses DNS answers and peer addresses during input validation and omits them from persisted observations. Existing audit entries store decisions without the hostname-to-address pair. The graph can show retained literal IP targets. Hostname-to-IP relationships remain unavailable until a data source explicitly stores that pair. URL and port relationships describe reported observations.
