# Independent reproduction: delegated authorization and resource boundary

Experimental rc7 evaluation for [issue #37](https://github.com/Nullvora/MCPShield/issues/37) and community feedback about direct API bypass and delegated payment revocation. This is a request for critical evaluation, not evidence of an independent audit, production readiness, or a guarantee of complete mediation.

## Quick start

Use a clean directory, Git and Python 3.12. This exercise uses the published PyPI wheel and the [tagged fixtures](https://github.com/Nullvora/MCPShield/tree/v1.1.1rc7/tests). Allow loopback traffic and child processes. No model API key, production credentials or real payment is needed. Confirm the commit is `e2b18a2729db528bf8a359750209ce457d688269` before running the fixtures.

```sh
git clone --depth 1 --branch v1.1.1rc7 https://github.com/Nullvora/MCPShield.git
git -C MCPShield rev-parse HEAD
python -m venv .venv
. .venv/bin/activate
python -m pip install "nullvora-mcpshield[postgres,provenance]==1.1.1rc7" -r MCPShield/examples/distributed/requirements.txt
python -m pip check
python -I -c "import mcpshield; print(mcpshield.__version__)"
python -I -m pytest -q MCPShield/tests/test_delegation.py MCPShield/tests/test_delegation_resource.py
python -E -s MCPShield/tests/delegation_langgraph_demo.py
```

On Windows PowerShell use `.venv\Scripts\Activate.ps1` for activation. If you already cloned the tagged repository for the quick check, reuse it from the parent directory. See [the security contract](DELEGATED_AUTHORIZATION.md) for the separate PostgreSQL and Linux isolation labs.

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

Use the [rc7 report form](https://github.com/Nullvora/MCPShield/issues/new?template=rc7_reproduction.yml) for ordinary test outcomes. Include effect counts, blocked decisions, environment and setup difficulties. Leave out raw logs, credentials, personal information and private configuration. Report suspected vulnerabilities [privately](../SECURITY.md).

Particularly valuable independent tests: revocation timing before and after durable authorization commit; concurrent sibling budgets; credential placement outside graph code; argument/schema/identity substitution; ledger recovery; resource-side idempotency and transactional revocation needs. Do not attempt to access any service or data outside your own explicitly authorized disposable environment.

## Evidence status

The [GitHub prerelease](https://github.com/Nullvora/MCPShield/releases/tag/v1.1.1rc7) and [PyPI package](https://pypi.org/project/nullvora-mcpshield/1.1.1rc7/) are available. Automated checks and maintainer exercises do not count as third-party validation.

Release scope: experimental embedded-host invocation grants; distributed single-use authority; identity integration; signed delegated chains with ancestor revocation and shared budgets; authenticated synthetic resource and reproducible agent-framework evaluation. The controls are opt-in and do not constitute an approval service, production payment integration, universal agent sandbox, resource-side transactional enforcement, or an exactly-once guarantee.
