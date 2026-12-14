# Workflow visualization

The workflow is an evidence-backed explanation of the offline pipeline. Open a stage
to see its description, available dates, related import batches, and audit decisions.
Authorization, imports, and lifecycle can be associated with their stored events.
Execution start, running, and completion status for stages without records are unavailable.
The workflow never interprets an absence of events as a completed or failed run.

The timeline uses bounded stored audit and batch events for the selected assessment
and, when available, its pinned scope. Reporting exports are files rather than database
events, and a database-wide migration is not assigned to an unrelated assessment.
