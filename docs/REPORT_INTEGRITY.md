# Report integrity

The advanced report captures its sections using one read-only SQLite transaction, including each pinned assessment in a comparison. The transaction closes before rendering. Canonical JSON identifies the captured snapshot via SHA-256. The manifest records the report ID, version, application version, assessment, revision, generation time and SHA-256 of the artifact. Generation parameters are captured with the report.

Use **Report verification** to check a local artifact's bytes against a manifest in the browser. The CLI verifier accepts an advanced report folder containing the expected artifact and `manifest.json`. With JSON it also recomputes the canonical snapshot digest. Keep the manifest separately when comparing an artifact to a trusted reference. These hashes establish consistency with the supplied manifest. Authenticity would require a trusted signature or an independently trusted manifest.

Generation and verification use fixed artifact names. Invalid parameters fail before rendering. A snapshot mismatch requires a new preview. Render failures return an error before the dashboard supplies a download. Report history is session-local, and downloaded report files and manifests can be kept for later verification.
