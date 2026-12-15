# Historical assessment comparison

Open **Compare Assessments**, switch to the historical view, and choose the comparison assessment. The selected assessment and its comparison retain their own IDs, pinned scope revisions and import history. Choose an optional inclusive UTC date range to focus on a particular interval.

The server reads both datasets in a single SQLite transaction. It uses canonical asset and observation identities and compares retained reported values. Scope differences are shown alongside results. An item can be present in both datasets, changed, or observed on one side. A missing item may reflect differences in scope, collection, import, or retention. Current availability and confirmed removal require separate evidence.

The aggregate counts and paginated differences have separate limits. Check the displayed evidence coverage and use a narrower date range when comparing large assessments. Follow retained evidence links to review provenance for a reported change.

First and last timestamps in the aggregate summary use millisecond precision. Linked evidence records preserve their original stored precision.
