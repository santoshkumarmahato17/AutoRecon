# Data quality and analyst insights

Phase 14 combines safe import decisions with checks of retained and redacted evidence. Each result identifies the assessment, rule, priority, supporting metric, sources and available references. Review the cited evidence or batch before deciding how to resolve an issue.

Observation links pass the recorded hostname, source, and batch when available so the Evidence Explorer can narrow its lookup to older records. A batch link filters retained observations to that batch. Audit IDs refer to retained decisions.

Import decisions supply rejection, duplicate and invalid counts. Retained observations support checks for unknown states, conflicting reports, unusual timestamps and missing provenance. A rule may use a bounded observation window. The dashboard reports that coverage. Legacy datasets may lack batch provenance and rejected raw input remains redacted.

- A high rejection share starts at 20% of the retained accepted, rejected and duplicate decisions in the selected period. The repeated-input insight starts at 10 retained duplicate decisions.
- A reported conflict requires different known values for the same canonical resource and recorded time. Evidence with unknown status is reported as a quality issue on its own.
- A stale-evidence insight uses the configured UTC age thresholds. Coverage gaps use categories with zero retained observations in the selected interval.
- Missing fields, unavailable asset identities, inconsistent normalization, repeated projected observations, and structurally incomplete batch summaries are surfaced with the retained references available to the rule. A separate rule cites batches linked to invalid decisions under the same pinned scope.

Rule IDs and input evidence determine the results. Generated timestamps identify when a report was evaluated. Review priority represents evidence quality and coverage. [Advanced analytics guide](ANALYTICS_AND_INSIGHTS.md)
