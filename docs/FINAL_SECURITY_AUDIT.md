# Final security audit

## Scope

Static review and controlled local testing of scope policy, evidence import, subprocess version checks, database maintenance, dashboard API, frontend, dependencies, and reporting.

## Findings

### Medium - Vitest suite resource contention

- Affected component: dashboard test runner.
- Reproduction: broad Vitest execution on this Windows host produced timeouts and cross-file interference.
- Impact: unreliable release verification despite passing isolated tests.
- Evidence: 89 tests pass when isolated or bounded; unbounded full runs timed out.
- Fix: configured 15-second test timeout, one worker, and serial file execution.
- Status: Fixed.
- Residual risk: Slow machines may still approach the timeout; CI should use the same settings.

### Medium - Bootstrap pip vulnerability

- Affected component: local virtual environment tooling.
- Reproduction: `pip-audit` identified 12 known vulnerabilities in pip 25.0.1.
- Impact: supply-chain vulnerability in environment bootstrap.
- Evidence: `pip-audit` before and after upgrade.
- Fix: upgraded bootstrap pip to 26.3.1.
- Status: Fixed.
- Residual risk: CI images and existing developers may have older pip releases.

### Informational - Live tool execution absent

- Affected component: external tool integration.
- Impact: users must not interpret offline adapters or tool detection as live reconnaissance.
- Evidence: source and previous phase audits.
- Status: Deferred by design.
- Residual risk: operator workflow could be mistaken for live collection unless documentation is followed.

### Informational - Audit log not externally anchored

- Affected component: SQLite audit and shared journal.
- Impact: a local actor with SQLite/filesystem access could alter retained records.
- Status: Accepted residual risk.
- Residual risk: no cryptographic or append-only remote journal is present.

## Critical/high findings

No verified critical or high scope-bypass, command-injection, SQL-injection, or dashboard mutation vulnerability was found in the audited implementation.
