# Dependency audit

## Method

- Reviewed `pyproject.toml`, `requirements.txt`, root and dashboard lockfiles.
- Ran `pip check`.
- Ran `pip-audit` in a disposable project virtual environment.
- Ran npm production audit and the npm lockfile install.
- Updated the environment bootstrap `pip` from 25.0.1 to 26.3.1 after the audit identified known vulnerabilities.

## Python results

- `pip check`: no broken requirements.
- `pip-audit`: no known vulnerabilities after upgrading bootstrap `pip`.
- The environment reports `pypdf` 6.21.4 and `rich` 14.3.4 as older than current releases. Their updates were not applied because the project constraints permit them and compatibility would require focused verification.
- `autorecon` 0.1.0 is a local editable package, not the unrelated PyPI package listed as an outdated result.

## Frontend results

- `npm ci`: clean installation.
- `npm audit --omit=dev`: 0 vulnerabilities.
- `npm run build`: passed.

## Reproducibility

- Python ranges are bounded in `pyproject.toml`; `requirements.txt` is an editable development install.
- The dashboard lockfile was used for a clean npm install.
- No Python lock/resolution artifact is provided. A fully pinned cross-platform Python lock is a remaining reproducibility improvement.
