# Known limitations

- Live Nmap, Subfinder, and HTTPX execution is not implemented.
- The tool-check command only detects executables and verifies fixed version arguments.
- There is no live DNS rebinding, proxy, transport, redirect, or connection-peer enforcement.
- Offline scope decisions prove only that supplied evidence matched the pinned revision.
- Operator identity is not cryptographically authenticated.
- No audit append-only sink or cryptographic audit-chain anchoring exists.
- No database-at-rest encryption is provided.
- No signed Windows installer or signed release artifacts are supplied.
- No Python cross-platform lockfile is provided.
- The project is Windows-oriented for final packaging validation, but the source also contains POSIX-oriented tests.
- Full Playwright smoke passed in Chromium; Microsoft Edge is available only if the local environment exposes an Edge channel.
