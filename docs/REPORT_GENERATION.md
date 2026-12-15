# Report generation

Open **Reports** in the localhost dashboard and select an assessment. Choose the report type, optional inclusive UTC dates, and sections. The comparison type also needs a second assessment. Preview the report, choose JSON, CSV, HTML, or PDF, and generate the export. Download both the artifact and its manifest.

The report builder uses the dashboard's trusted local database and read-only access model. Inventory reports page through retained evidence using stable record identifiers. The preview records the input snapshot digest, and generating from that preview checks that the retained report data still produces the same digest. Refresh the preview if evidence has changed. The renderer caps canonical snapshot data at 2 MiB and each artifact at 4 MiB.

The CLI's existing `autorecon report generate` flow continues to produce owner-authorized report bundles. `autorecon report verify --report-dir DIRECTORY` verifies a downloaded advanced artifact and manifest placed together in a local directory. The dashboard works with fixed filenames and lets the browser choose where to save them.
