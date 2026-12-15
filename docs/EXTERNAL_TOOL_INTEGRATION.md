# Offline external tool evidence

Tool Integrations and the tool-evidence status command look for local PATH candidates without executing them. The existing explicit tools command checks versions. A supplied capture can be normalized without installing its producer tool.

| Adapter | Supported input | Existing importer |
| --- | --- | --- |
| Nmap | UTF-8 XML with one literal IP per host and explicit TCP states | ports import |
| Subfinder | Hostname text or JSON Lines with the host field | subdomains |
| ProjectDiscovery HTTPX | JSON Lines with an origin, status, dns_answers, expected_ip and observed_peer | hosts |

    autorecon tool-evidence status
    autorecon tool-evidence normalize nmap --input captured.xml --scope-db assessment.sqlite3 --assessment-id ASSESSMENT_UUID --observed-at 2026-12-15T06:00:00Z --authorized --dry-run

Replace the UUID and timestamp with your recorded assessment and capture values. Remove --dry-run to emit normalized records on stdout. Save those records in a UTF-8 file. Stderr contains a receipt with the full source digest, source tag, assessment, revision and capture timestamp. Nmap records include a source tag and digest reference. Use the receipt's source tag with --source when handing Subfinder and HTTPX records to their existing importers.

Subfinder and HTTPX require --parent. HTTPX accepts previously retained hostnames with explicit address provenance. Redirects, nonstandard HTTP ports and arbitrary response bodies are outside the supported profile. Unmodified HTTPX output without observed peer evidence cannot pass that profile.

Use the [offline target preflight](TOOL_EXECUTION_LIFECYCLE.md) to check an assessment, its pinned revision, and explicit targets before working with a supplied capture. Normalization and import still perform their own checks.
