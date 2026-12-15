# Tool evidence preflight and lifecycle

AutoRecon can validate whether explicit targets fit an existing offline evidence profile. The CLI checks the active assessment and the recorded pinned approval before evaluating any targets. It requires an explicit acknowledgement and accepts an optional expected revision. It checks the same pinned approval again before returning success.

Supported input is one to 32 individual targets. The Nmap evidence profile accepts literal IPv4 or IPv6 addresses. The Subfinder evidence profile accepts DNS names within the approved domain scope. The ProjectDiscovery HTTPX profile accepts previously recorded hostnames that also have an approved standard HTTP or HTTPS origin. All targets must pass. Equivalent target spellings count once in the receipt.

The receipt contains the tool evidence profile, assessment ID, pinned revision and count. It records a local preflight only. No subprocess, DNS lookup, journal write, evidence import or live execution state accompanies the receipt. The existing normalizer and scoped importer still validate the eventual evidence and its capture provenance.

Use an existing approved assessment and a target inside its pinned scope.

    autorecon tool-evidence preflight --help
    autorecon tool-evidence preflight nmap --scope-db assessment.sqlite3 --assessment-id ASSESSMENT_UUID --expected-revision 1 --target 192.0.2.10 --authorized

Replace the example address, assessment ID and expected revision with values from your local evidence fixture. The command returns exit code 0 for successful validation, 2 for invalid options, and 1 for authorization, scope or database failures. Existing scoped import commands retain their own exit-code conventions.

The live execution states, launch orchestration, executable version gates, timeouts, cancellation and process cleanup are outside this implementation. The shared journal continues to record the existing authorized offline operations.
