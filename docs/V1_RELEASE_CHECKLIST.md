# v1 release checklist

## Release decision

- [ ] Release recommendation is not promoted beyond evidence.
- [ ] No unresolved Critical or High security finding.
- [ ] Stable `1.0.0` promotion confirmed separately.
- [ ] All locally generated artifacts are checksummed.
- [ ] Project license status is explicitly documented.

## Current candidate

- Proposed version: `1.0.0-rc.1`
- Phase 20 classification: Beta ready
- Stable 1.0.0 status: Not promoted

## Verification

- [ ] Clean Windows Python 3.12 environment
- [ ] CLI install, version, and configuration
- [ ] Database migration, verification, backup, and restore
- [ ] 411 Python tests and 1 skipped test baseline
- [ ] 89 dashboard unit tests
- [ ] 9 Playwright browser tests
- [ ] Frontend build and typecheck
- [ ] Ruff and pip checks
- [ ] Wheel and sdist build
- [ ] Wheel install in a separate environment
- [ ] Dependency audit

## Repository

- [ ] No `.env`, database, log, report, credential, or private-key file
- [ ] No generated `dist`, `.venv`, `node_modules`, cache, or test-result file tracked
- [ ] README and all release documents reviewed
- [ ] Existing user changes preserved
- [ ] No commit, tag, push, upload, or public release
