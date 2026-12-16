# AutoRecon 1.0.0-rc.1 release candidate notes

This candidate packages the offline assessment CLI, database maintenance, and assessment reporting. The repository contains the optional local dashboard frontend, built separately with npm. The [Phase 11 audit](PHASE_11_AUDIT.md) records the verification and release recommendation.

- Use the [operator guide](OPERATOR_GUIDE.md) for Windows installation, configuration, assessment imports, database maintenance, and reporting.
- Prefer a clean virtual environment for acceptance testing. Verify the accompanying SHA-256 file before installing a known copy of the wheel. Check `autorecon --version` and `autorecon config validate` after installation.
- For an older database, verify it and make a backup before running the explicit migration. Work with a disposable copy when testing recovery. Use the [database guide](PHASE_9_AUDIT.md) for the supported schema and restore behavior.
- Review the [report verification rules](PHASE_10_AUDIT.md) before sharing a report. Report coverage describes stored evidence, and vulnerability severity remains unclassified.

The candidate is intended for controlled local use. Live scanning, remote dashboard hosting, and cross-platform support beyond the verified environment are outside this release recommendation. See [CHANGELOG.md](../CHANGELOG.md) for the feature list.
