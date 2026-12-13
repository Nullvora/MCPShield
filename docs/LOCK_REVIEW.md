# Offline lock review (candidate)

Compare a previously reviewed lock and a separately captured candidate without launching a server or contacting a network:

    mcpshield review-lock original.lock candidate.lock review.json

The indented JSON report contains exact SHA-256 file digests, counts of added/removed/changed/unchanged tools, baseline-relative field hashes and directional triage for changed definitions. Server and tool names are hashed by default; changes to server and lock metadata are identified by hashes. The legacy tool digest verifies selected fields only, not origin or full metadata authenticity. Hashes and structural signals may still be sensitive.

To inspect the actual before/after entries locally, explicitly opt in:

    mcpshield review-lock original.lock candidate.lock private-review.json --include-text

The opt-in report contains unredacted tool definitions, server metadata and lock metadata for changed records. It may contain secrets, private endpoints, prompt injection and personal data. Store it in a restricted directory, open as plain JSON text, do not feed it into an agent or upload it. JSON serialization escapes control and non-ASCII characters; viewers that decode these may render untrusted content. This is a local snapshot comparison, not a reconstruction of past plaintext from hashes.

Both input snapshots are limited to 8 MiB each, 4096 servers and 4096 total tools per lock. Reports are limited to 24 MiB. Malformed JSON, duplicate keys, invalid selected-field pin digests and oversized inputs fail without writing a report. Output is created exclusively with mode 0600 on platforms supporting Unix permission bits; use OS ACLs where needed. Existing files are never replaced. No report implies approval. Review the exact digests, then separately decide whether to use approve-lock as documented in DRIFT_INTELLIGENCE.md. Keep originals. This command does not sign locks, establish provenance, detect server behavior or automatically advance trust.
