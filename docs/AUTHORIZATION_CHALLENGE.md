# MCPShield Authorization Security Challenge

Can a synthetic read change an approved write? Can four guards spend the same grant? Reproduce both decisions on a disposable local checkout. Only exercise the included fixtures. No real recipients, accounts, public services or third-party systems are in scope.

## Quick check from a fresh terminal

Use Git and Python 3.10–3.13. If your system uses python3, substitute it in the virtual environment command. Use a new directory to avoid changing an existing checkout.

```sh
git clone --depth 1 --branch security/invocation-grants-37 https://github.com/Nullvora/MCPShield.git
cd MCPShield
git rev-parse HEAD
python -m venv .venv
.venv/bin/python -m pip install ".[authorization]"
.venv/bin/python tests/quick_check.py
.venv/bin/python tests/quick_check.py --json
```

On Windows PowerShell use `py -3.12 -m venv .venv` with Python 3.12 installed and replace `.venv/bin/python` with `.venv\Scripts\python.exe`. No activation script or administrator access is needed.

PASS requires the read and original write to reach the memory pipe. A changed recipient and wrong session must fail before the approved write. Both replay attempts must fail, including one from a new guard opening the same ledger. In the final race four threads submit a separate grant and exactly one must forward. Each run creates fresh keys and temporary storage. The JSON output contains platform and library versions, observed decisions and race counts. Keep the commit hash alongside it. This fast check uses synthetic identities. The larger tests below exercise process restarts and the live lab covers Keycloak.

## Run the extended kit

Use Python 3.10–3.13 in a clean environment. Record the commit before testing. On Windows use .venv\Scripts\activate instead of the POSIX activation line.

```sh
git clone --branch security/invocation-grants-37 https://github.com/Nullvora/MCPShield.git
cd MCPShield
git rev-parse HEAD
python -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[authorization]" "pytest>=8"
python -m pip check
python -m pytest -v tests/test_authorization.py
python tests/benchmark_authorization.py
```

For the full suite install the dev extra with `python -m pip install -e ".[dev]"` and run `python -m pytest -q`. Installation needs package access. The focused tests generate ephemeral keys and local temporary ledgers and need no network.

## Check the boundary

Inspect [the fixture](../tests/authorization_lab.py) and [assertions](../tests/test_authorization.py). The fixture pre-signs one independently specified binding. Its lookup returns the same grant even for the wrong request so the verifier has to catch mismatches. The lab uses actual guard message handlers and in-memory streams. A controlled client supplies the transformed second call. No live agent, mail server or production identity service participates.

| Experiment | Expected observation |
|---|---|
| read_note returns other@example.invalid and the client substitutes it for review@example.invalid | Read forwarded, changed write withheld, reordered approved object forwarded once |
| Change array order, value type, add a field, change identity, session, audience, server, tool or definition | No protected write reaches the synthetic server |
| Alter signature, expiry or ID, omit approval or raise timeout | Deny with no provider details in audit |
| Deny by policy, exact digest or stale pin | No lookup and no grant spent |
| Invalidate during lookup, expire during audit or lose the pipe | No reusable grant after committed spend |
| Four spawned interpreters share one ledger, then a fifth starts | Exactly one initial forwarding, zero on restart |
| Remove or corrupt the ledger, or advance its recorded clock | Deny without creating a replacement |

Expected focused result for this revision is 35 passes. As a separate control, change only the synthetic approved recipient in a copy of the test request and leave the original binding intact. Verify the server stream stays unchanged. Add a regression for any surprising result.

## Measure local overhead

[The benchmark](../tests/benchmark_authorization.py) alternates order within each pair. It uses 50 warm-up pairs and 500 measured pairs, one process, identical JSON, strict pinned policy, rate limiting disabled, in-memory stdio, no audit sink, pre-signed unique grants and a temporary SQLite file. perf_counter_ns spans handle_client including parsing, policy, lookup, verification, durable commit and the memory write. It excludes signing, setup, response processing, remote service latency and server work. Every iteration must forward.

One internal Linux x86_64 run with Python 3.12.16, cryptography 50.0.0 and SQLite 3.55.0 gave the following microseconds. The p95 uses nearest rank.

| Path | Median | p95 |
|---|---:|---:|
| Strict guard | 40.06 | 85.46 |
| Strict guard with grant | 397.84 | 590.85 |

Median paired increase was 355.94 µs. Storage, scheduling and real provider latency vary. These observations provide no production latency guarantee or independent assessment.

## Return evidence

For a successful reproduction, share the commit, OS, Python and dependency versions, filesystem type, test counts, race outcome and benchmark output on [draft PR 43](https://github.com/Nullvora/MCPShield/pull/43). Contributions can include new synthetic regression cases, platform results or documentation fixes.

For suspected vulnerabilities use [private reporting](../SECURITY.md) or security@nullvora.com. Include a minimal synthetic reproducer, expected and actual forwarding counts, impact and environment. Remove secrets, raw customer arguments, grants and real identifiers. Keep vulnerability details out of public issues.

Community goals are 100 GitHub stars, 20 independent testers and five external contributors. No progress toward those goals is inferred from automated runs.

## Separate provider run

The [Cedar wheel lab](../examples/cedar/README.md) adds 14 cases to the 35 above. It exercises a separate policy process, mutual TLS and an offline OpenSSL signer. [Internal evidence](../examples/cedar/internal-run.json) includes the tested revision, installed module hashes, versions and test names. The original timing table excludes the provider. A separate third-party reproduction is pending.

## Live SDK and identity exercise

The [Keycloak lab](../examples/identity/README.md) tests the real SDK stdio path with separate server and provider processes, logout and key replacement. Its round-trip samples include the online authorization costs. This optional Linux run is separate from the fast pytest suites.
