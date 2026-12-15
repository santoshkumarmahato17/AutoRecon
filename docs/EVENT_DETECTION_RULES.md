# Event detection rules

| Rule ID | Trigger and supporting record | Severity |
| --- | --- | --- |
| `assessment_opened` | Recorded acknowledgment in the pinned assessment audit | Info |
| `scope_revised` | Recorded allowed scope revision event | Info |
| `assessment_completed`, `assessment_cancelled`, `assessment_archived` | Corresponding allowed lifecycle audit record | Success, Warning, Info |
| `import_recorded` | Retained import batch | Success |
| `import_rejected` | One or more rejected records and zero accepted or duplicate records in a committed batch | Error |
| `import_partial` | A committed batch with rejected records plus accepted or duplicate records | Warning |
| `rejection_rate` | Rejected share at or above the configured percentage of accepted, rejected and duplicate records | Warning |
| `duplicate_evidence` | Retained batch duplicate count meets its configured threshold | Warning |
| `invalid_evidence` | Retained batch contains a recognized input-validation reason | Warning |
| `evidence_denied` | Assessment import audit records a denial without a valid retained batch association | Warning |
| `evidence_provenance_missing` | At least one accepted import audit record has no valid retained batch link | Warning |
| `approval_expiring`, `approval_expired` | Active assessment and recorded pinned deadline inside the warning window or already past it | Warning |

Retained audit records without a dedicated notification remain available in the timeline as `audit_recorded` or `evidence_audit`. A single rejected batch can produce distinct notifications such as an invalid-evidence warning and a rejection-threshold warning. A retained HTTP observation reporting an unreachable or failed endpoint still counts as accepted evidence if its import validation passed.

Projection identity includes the pinned assessment, revision, source, reference, rule and display type. An approval warning and its expired form share the same deadline identity. A missing-provenance warning uses one identity per assessment revision and cites its latest matching audit row in the source window. Repeated reads do not write or enqueue work. Identical import retries reuse the existing committed batch when import history supports replay. Legacy audit decisions lack an import batch key and are distinct per audit row.

Current database readiness and report outcomes use their own observed state. A rolled-back import, CLI database command or failed server startup does not have a retained entry in this projection. This avoids mislabeling rejected data as an application exception.
