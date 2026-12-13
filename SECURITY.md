# Security policy

AutoRecon handles supplied assessment evidence on a trusted local workstation. Restrict filesystem access to scope databases, backups, generated reports, and logs. Run the dashboard on IPv4 loopback with the exact configured frontend origin. See the [operator guide](docs/OPERATOR_GUIDE.md) and [security design](docs/SECURITY.md) for the relevant boundaries.

Report a suspected vulnerability privately through GitHub's security reporting feature when the repository offers it, or through an existing private channel with a maintainer. Include the affected version, operating system, expected and observed behavior, and impact. Use a synthetic example and omit credentials, real assessment evidence, private URLs, and database copies. Discuss public disclosure timing with the maintainer.

The [Phase 11 audit](docs/PHASE_11_AUDIT.md) records which environments and controls were tested, along with known limitations.
