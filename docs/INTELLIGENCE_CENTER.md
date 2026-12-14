# Intelligence center

Start the existing loopback API with a local assessment database and open the dashboard.
Choose an assessment in the header. The intelligence pages keep that selection in the URL
and validate the returned assessment ID and pinned revision before displaying evidence.
The original Overview, Hostnames, HTTP Observations, Audit, and their CSV exports remain available.

The intelligence overview summarizes available evidence and recorded lifecycle, with
assessment-wide totals identified separately. Evidence Explorer supports paginated
hostname, status, state, source, batch, and UTC date filters. Its detail drawer displays
the selected record and its provenance. Rejected values remain redacted in Audit.
System Health shows the read connection status, schema version, database size, and counts.
Use `autorecon db verify`, `backup`, or `restore` to administer a local database.

See [workflow](WORKFLOW_VISUALIZATION.md), [assets](ASSET_GRAPH.md), and
[analytics](ANALYTICS_AND_INSIGHTS.md).
