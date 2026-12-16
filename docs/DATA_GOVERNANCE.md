# Experimental data-domain contracts (research candidate)

This opt-in embedded Python integration is a narrowly scoped security experiment, not a release or a general information-flow system. It addresses a research problem distinct from invocation authorization: a legitimate agent can have permission to read multiple datasets and write a report, yet their combination may be forbidden at the report destination.

## Contract and enforcement

A trusted host supplies a version-1 JSON-compatible contract. Each exact (server, tool) entry binds a SHA-256 digest of its complete reviewed tool definition (use `argument_digest`, not the abbreviated pin hash), potential input data domains (`reads`), allowed previously exposed domains (`accepts`) and optional forbidden combinations of two or more domains. These are operator-reviewed fixed tool endpoints, not assertions from tool annotations, agent requests or a model. Unknown tools, changed/incomplete pins, malformed contracts, and denied combinations/domains fail closed for guarded tool calls. No scoring can override a deny.

Use an independently reviewed lock and strict enforced pins. The host constructs one `DataGovernance` instance per authenticated root run and shares that same instance across all participating guards; if invocation authorization is configured, the principal and originating session must match. A contract with multiple fixed source/sink endpoints can specify different policies for each. No wildcard destinations, implicit classification, dynamic redaction or declassification are provided. If a tool accepts a configurable destination, a trusted host must bind that destination using its existing exact argument or invocation-grant policy; an endpoint rule alone does not establish where the server actually writes.

Example shape (replace the digest with the digest of the actual reviewed full definition):

```json
{
  "version": 1,
  "domains": ["hr", "marketing", "directory"],
  "tools": [
    {
      "server": "public",
      "tool": "write_report",
      "definition_sha256": "sha256:REPLACE_WITH_COMPLETE_DEFINITION_DIGEST",
      "reads": [],
      "accepts": ["marketing", "directory"],
      "forbidden_combinations": [["marketing", "directory"]]
    }
  ]
}
```

A `reads` entry describes a domain the tool may expose in its response. A successful dispatch decision records that potential exposure *before* sending the call, even if the server later fails or does not return data. The state is monotonic until the trusted host retires the entire run; there is no reset or model-controlled declassification. Each tool is conservatively treated as a possible outbound transfer, so it must accept all previous exposure. The final check and exposure reservation are serialized in the shared in-process object. Existing authorization and pins still apply; contract denial before authorization does not consume a grant. A decision invalidated during a later authorization lookup may burn a grant but does not intentionally forward the denied call. This is not a transactional resource-side commitment.

## Reproduce locally

From the source checkout in an isolated Python environment:

```sh
python -m pip install -e ".[dev]"
python -m pytest -q tests/test_data_governance.py
python tests/governance_stdio_demo.py
```

The live fixture runs two real stdio child processes with a shared governance context and a temporary synthetic effect journal. It allows a marketing-only public write, blocks the later transformed HR-plus-marketing public write and permits the internal write. Expected: exactly one public write, one internal write, two guarded children, HMAC audit verification and zero selected HR canary matches in the audit. The unit suite separately checks individually permitted domains that become forbidden when combined, unknown tools, full definition binding, mutation of input configuration, concurrent exposure, denied authorization consumption, and invalid policy configuration. No network, model API key, real HR data or production credentials are needed.

## Security boundaries and next steps

- Covers guarded `tools/call` only. Resources/prompts, server-initiated requests, other protocol messages, direct APIs, arbitrary child file/network activity, credentials, local memory and untrusted host code require separate isolation and mediation. Do not treat this as a comprehensive DLP product.
- Host-controlled labels describe potential data access, not proof of semantic lineage. All past domains are treated as present, including errors and blocked results. This may overblock legitimate work.
- The ledger is process-local; persistence, multi-host atomicity, root-run lifecycle and recovery are outstanding. A fresh object must not be used to continue a prior exposed run.
- The trusted host must review the complete contract and lock, isolate children, ensure every relevant tool is mapped and constrain real destinations; signed policy distribution, independent issuer/workload attestation, trusted external policy storage and enforcement at the actual resource remain future work.
- Default argument capture is prohibited. Other metadata, error strings and tool names may still be sensitive; do not export raw production traces.
- This is a candidate for review and independent reproduction, not a claim of production readiness or independent assessment. Do not change the release version or publish registry artifacts from this branch.

## Research sequencing

1. Independently reproduce and measure this fixed-endpoint challenge.
2. Bind the contract identity/digest and lifecycle to authenticated root delegation and a durable, shared ledger; test revocation, concurrent reads/writes, recovery, and untrusted context reset.
3. Explore SPIFFE/SPIRE workload identity and explicit token-exchange lineage; then contract-aware telemetry and bounded human review.
4. Evaluate runtime risk signals separately from hard decisions. Compensation requires explicitly authorized, resource-specific reversible operations; never assume rollback of irreversible effects.
