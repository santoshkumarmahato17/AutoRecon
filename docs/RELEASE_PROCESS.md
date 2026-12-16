# Release process

This repository does not publish, tag, upload, or create GitHub releases automatically.

## Pre-release

1. Confirm the Phase 20 classification and unresolved findings.
2. Update `VERSION`, Python and dashboard package versions, changelog, and release notes together.
3. Run the Windows CI workflow and local acceptance suite.
4. Build wheel and source distribution.
5. Verify package contents and install the wheel in a separate environment.
6. Generate SHA-256 checksums locally.
7. Review license and third-party notices.
8. Complete `docs/V1_RELEASE_CHECKLIST.md`.

## Stable promotion

Stable `1.0.0` promotion requires explicit evidence and maintainer approval. Do not promote simply because the release-candidate tag or package exists.

## Manual review commands

```powershell
git status --short --branch
git diff --stat
git diff --check
git add VERSION CHANGELOG.md README.md pyproject.toml autorecon docs dashboard
git diff --cached --stat
git diff --cached --check
git commit -m "Prepare AutoRecon 1.0.0-rc.1"
git push origin main4
git tag -a v1.0.0-rc.1 -m "AutoRecon 1.0.0-rc.1"
git push origin v1.0.0-rc.1
```

Do not run the commit, push, or tag commands unless the maintainer explicitly approves them.
