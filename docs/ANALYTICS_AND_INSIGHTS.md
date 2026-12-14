# Analytics and insights

Open **Analytics** and switch to **Advanced analytics** for the Phase 14 report. It adds recorded evidence source, validation and date distributions, daily trends, a freshness table, data-quality findings, and an assessment summary with suggested review actions. Keep the selected assessment and its pinned revision in view when investigating a metric.

Dates refer to UTC calendar days. The report uses recorded observations and retained import decisions, including reported HTTP, port, and directory outcomes. Days with missing history carry no evidence of coverage. Scope and provenance limits are shown with the figures.

In **Analyst summary**, choose a second assessment under **Historical changes** to see observation change counts, pinned revisions, and any scope or coverage limitations for the report's date range. The full history view provides record and relationship details. HTTP and port trends show zero for an absent status bucket on a day with recorded observations of that type. Days without observations of that type remain unavailable.

[Historical comparison](HISTORICAL_COMPARISON.md) · [Evidence freshness](EVIDENCE_FRESHNESS.md) · [Data quality](DATA_QUALITY_ENGINE.md)

Charts derive distributions from the local assessment database. HTTP and directory
status families separate other and unavailable values. Port states are supplied claims.
Import quality summarizes recorded accepted, duplicate, invalid, and rejected decisions.
Legacy databases can lack lifecycle and batch history. Recent time-series queries
show a bounded set of recorded days and do not fill gaps with invented observations.

Insights explain measurable evidence gaps or quality issues and give a suggested
analyst action. The UI does not assign an exploitability score from observed ports,
HTTP statuses, or missing evidence. Assessment comparison shows exact recorded count
deltas and comparison of bounded observation samples. A sample-only difference
does not establish disappearance or removal.
