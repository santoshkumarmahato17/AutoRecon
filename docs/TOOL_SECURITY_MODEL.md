# Tool evidence security model

Before opening a capture, the CLI requires explicit acknowledgement and checks the active pinned assessment. It validates reported targets, rejects unsupported formats and extended XML declarations, and rechecks the pinned scope before returning output. The normal evidence importer applies its original authorization and validation again.

Offline normalization performs no subprocess execution or network access. Dry run performs local validation without writing evidence or an operational event. Candidate detection returns only a boolean and does not verify executable identity. The dashboard endpoint is GET-only.

Live tool execution, process timeout and cancellation, active redirect handling and execution-time version compatibility are outside this implementation. A source digest identifies the supplied file. It does not authenticate its producer or verify the capture timestamp.
