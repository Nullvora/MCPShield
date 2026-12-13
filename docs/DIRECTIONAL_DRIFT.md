# Directional drift intelligence (candidate)

Directional signals are triage hints attached to baseline-relative pin_drift evidence when field evidence is enabled and the legacy pin digest verifies. They do not change strict or adaptive enforcement, approve a lock, claim actual behavior or assign a CVSS score.

Version 1 uses fixed signal codes and low/medium/high labels. It highlights declared safety hint transitions, model-visible description changes, top-level required/property additions and removals, destination-like property names, changed existing property definitions, loss of an explicit additionalProperties:false constraint and other top-level schema changes. Destination detection is a heuristic token match, not data-flow analysis. Read-only and destructive annotations are untrusted server claims. No severity means only that no supported signal was emitted.

Canonical object key order is ignored. Required array reordering can still trigger the existing pin digest; the directional comparison uses sets to avoid claiming fields were added or removed. No whitespace normalization of descriptions, name auto-approval or output schema exclusions. Nested schemas, references, combinators and arbitrary constraints are not semantically compared; changes receive generic signals, not claims about the accepted input language. Unknown baseline fields are not authenticated by the legacy pin digest.

Audit output contains fixed codes, severities and selected counts, not property names or raw text. These details still disclose structural information. Hash-only mode omits directional details. No new telemetry fields are added. Keep existing log access restrictions and retention controls. Existing tool names and other event fields may remain sensitive. No new production accuracy claim is made.

See [drift intelligence](DRIFT_INTELLIGENCE.md) and [community feedback](COMMUNITY_FEEDBACK.md). The initial tests are maintainer-authored; independent benign/adversarial cases are invited through issue #29.
