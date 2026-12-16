# Independent reproduction: delegated authorization and resource boundary

Experimental rc7 evaluation for [issue #37](https://github.com/Nullvora/MCPShield/issues/37) and community feedback about direct API bypass and delegated payment revocation. This is a request for critical evaluation, not evidence of an independent audit, production readiness, or a guarantee of complete mediation.

## Quick start

Use a disposable Python 3.12 environment and the exact rc7 tagged source once [published](https://github.com/Nullvora/MCPShield/releases/tag/v1.1.1rc7), or the candidate revision containing this document. No model API key, paid service, cloud account, production database, real payment or production credentials are needed. Allow loopback traffic and child processes. Do not point anything at a real resource. From the repository root, in a clean shell:

```sh
git rev-parse HEAD
python -m venv .venv
. .venv/bin/activate
python -m pip install ".[postgres,provenance]" -r examples/distributed/requirements.txt
python -m pip check
python -m pytest -q tests/test_delegation.py tests/test_delegation_resource.py
python tests/delegation_langgraph_demo.py
```

For Windows, use the equivalent virtual-environment activation in PowerShell. Run the full TLS coordination and Linux namespace tests separately using the commands and requirements in [the security contract](DELEGATED_AUTHORIZATION.md). Use the exact commit hash and record your Python and platform versions with your result. The database and live graph probes create temporary synthetic data and clean it up; the test resource listens only on a random loopback port.

## What the live demonstration actually checks

The deterministic LangGraph workflow controls requests over operating-system pipes to the real StdioGuard and a real child process implementing the MCP stdio request/response flow. A trusted fixture pre-signs the fixed grant chains. A separate ephemeral key signs reviewed lock bytes, the tampered snapshot is rejected, and each embedded guard receives the parsed verified lock without rereading the file. The executor alone receives a short-lived synthetic bearer credential in its explicit environment; it uses the exact arguments forwarded by the guard, cannot redirect its request, and calls only the loopback payment resource. The graph fixture is trusted Python code; this is not a claim that arbitrary or compromised graph code cannot read the host process or its secrets.

| Scenario | Required result |
|---|---|
| Reviewed signed lock / tampered lock | Verified / rejected before launch |
| Direct request without resource credential | HTTP 401 |
| Second-hop destination substitution | Guard blocks |
| Approved $500 payment | HTTP 201; one durable synthetic effect |
| Replay of identical leaf certificate | Guard blocks |
| Fresh approved grant for the existing operation | HTTP 200; no second effect |
| Fresh small payment after shared budget exhaustion | Guard blocks |
| Agent A revoked before Agent B consumes its pre-issued leaf | Guard blocks, no additional effect |
| Audit integrity and selected sensitive-data canaries | Verified HMAC chain; zero canary matches |

The expected final summary is one effect of 50,000 minor units, 100,000 units of nonrefundable authorization budget spent (two grants; the duplicate operation is idempotent), two successful grant consumption records, four guard blocks, and zero selected audit canaries. The exact number of ordinary audit records can change as logging evolves. The separate PostgreSQL tests check TLS verification, privilege separation, concurrency, restart, budget, ancestor revocation and uncertain commit; the separate network probe checks an isolated child has neither access to the host listener nor the synthetic credential canaries.

## Report a test

Include the revision, platform/Python, command, expected and observed decision, whether a synthetic effect occurred, and sanitized evidence. Report surprising results, not just passes. Do not post secrets, private configuration, tokens, certificate bodies or production traces. Use [issue #37](https://github.com/Nullvora/MCPShield/issues/37) for design/reproduction discussion, [issue #29](https://github.com/Nullvora/MCPShield/issues/29) for the general challenge, and the repository's [security policy](../SECURITY.md) for vulnerabilities.

Particularly valuable independent tests: revocation timing before and after durable authorization commit; concurrent sibling budgets; credential placement outside graph code; argument/schema/identity substitution; ledger recovery; resource-side idempotency and transactional revocation needs. Do not attempt to access any service or data outside your own explicitly authorized disposable environment.

## Release and independent-review gates

- [ ] Review the independent signed-provenance change and the ordered authorization stack. Resolve conflicts against main, then run the combined integration tree.
- [ ] Required CI jobs green; runner cancellations/queues distinguished from failures. Archive exact tested revisions, package build, static and runtime benchmark results, distributed TLS tests and live reproduction.
- [ ] Review threat model, trusted issuer responsibilities, strict protected-tool configuration, credential/OS boundaries, rollback and recovery limitations, and resource commit semantics.
- [ ] Independently reproduce the test or record clearly that independent review remains outstanding. Do not claim independent certification.
- [ ] Maintainer explicitly approves merge and release, then chooses the next prerelease version, generates release notes from the merged tree, verifies package provenance, and verifies fresh installation before announcing it.

Release scope: experimental embedded-host invocation grants; distributed single-use authority; identity integration; signed delegated chains with ancestor revocation and shared budgets; authenticated synthetic resource and reproducible agent-framework evaluation. The controls are opt-in and do not constitute an approval service, production payment integration, universal agent sandbox, resource-side transactional enforcement, or an exactly-once guarantee.
