# MCPShield metadata and runtime benchmark v1

This maintainer-designed suite adds 18 paired metadata target-rule decisions and 12 in-memory runtime scenarios. It measures selected tool metadata rules and observable guard forwarding/block responses, including strict pinning and adaptive title normalization. It does not launch a server, execute a configured tool, access the filesystem paths in fixtures, or contact the URLs. The fake process holds bytes only. Audit logs are temporary and signed with a synthetic test key.

Run from the repository root with Python 3.10+ in an isolated environment:

```bash
python -m pip install .
python benchmarks/run_metadata_runtime.py --output metadata-runtime-results.json
```

Metadata positives and negatives are labeled against the particular rule, not overall safety. Runtime positives mean a call is expected to be blocked and must not be forwarded. Runtime negatives must be forwarded without a fabricated blocked response. Adaptive padding additionally checks that the reviewed title is restored. Each audit chain must verify. Any exception invalidates the aggregate metrics; ordinary detection mismatches remain in the output rather than being suppressed. Reports retain per-case decisions without real credentials or private data.

This suite is not independent, not a production effectiveness estimate, and not end-to-end transport or server behavior testing. Timing includes in-memory processing and audit I/O on the CI runner. Coverage does not include network isolation, real MCP clients, remote HTTP proxying, or general prompt-injection resilience. External contributions should document expected behavior before running the scanner and use synthetic inputs.
