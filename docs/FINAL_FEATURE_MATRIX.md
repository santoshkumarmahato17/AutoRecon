# Final feature matrix

| Capability | Classification | Evidence |
|---|---|---|
| Assessment and pinned scope lifecycle | Implemented and verified | CLI/storage tests and 411-test Python suite |
| Offline hostname/HTTP/port/directory imports | Implemented and verified | Import and scope tests |
| Nmap/Subfinder/HTTPX offline normalization | Implemented and verified | Supplied tool evidence tests |
| Tool detection and fixed version checks | Implemented and verified | Tool checker tests |
| Live tool process execution | Not implemented | `supplied_tools.py` deliberately normalizes files only |
| Process timeout/cancellation/cleanup | Partially implemented | Version checks have timeout; live execution lifecycle is absent |
| Scope revision pinning | Implemented and verified | Scope and database tests |
| Approval expiry enforcement | Implemented and verified | Scope/import tests |
| Live DNS/peer/redirect validation | Deferred by design | Offline evidence-only implementation |
| SQLite backup/restore | Implemented and verified | Database management tests |
| Reports JSON/CSV/HTML/PDF | Implemented and verified | Reporting tests |
| Formula-safe CSV | Implemented and verified | Frontend CSV tests |
| Loopback read-only dashboard | Implemented and verified | API and browser smoke tests |
| Dashboard mutation endpoints | Not implemented | Router contains GET routes only |
| Shared event journal | Implemented and verified | Shared event tests |
| Notification lifecycle | Implemented and verified | Dashboard and monitoring tests |
| Windows CLI/install verification | Implemented but partially verified | Python 3.12 clean environment and CLI smoke |
| Wheel/source packaging | Requires manual operational validation | Build tooling needs final `build` package invocation |
| Windows signed installer | Not implemented | No installer/signing pipeline |
| Playwright Chromium smoke | Implemented and verified | 9 Playwright tests passed |
| Production Edge channel | Requires manual operational validation | No Edge-only smoke run was available |
