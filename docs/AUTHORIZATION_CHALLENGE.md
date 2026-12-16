# MCPShield Authorization Security Challenge

Can a synthetic read change an approved write? Can four guards spend the same grant? Reproduce both decisions on a disposable local checkout. Only exercise the included fixtures. No real recipients, accounts, public services or third-party systems are in scope.

## Quick check with the published package

Use Git and Python 3.10–3.13 in a fresh directory. The installation needs internet access. The check runs offline with synthetic data. Keep the terminal in the parent directory so the package comes from the virtual environment. Compare the printed commit with `e2b18a2729db528bf8a359750209ce457d688269` before running the test.

```sh
git clone --depth 1 --branch v1.1.1rc7 https://github.com/Nullvora/MCPShield.git
git -C MCPShield rev-parse HEAD
python -m venv .venv
.venv/bin/python -m pip install "nullvora-mcpshield[authorization]==1.1.1rc7"
.venv/bin/python -I -c "import mcpshield; print(mcpshield.__version__)"
.venv/bin/python -E -s MCPShield/tests/quick_check.py --json
```

On Windows PowerShell, use the same Git commands followed by these commands. No activation or administrator access is needed.

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install "nullvora-mcpshield[authorization]==1.1.1rc7"
.venv\Scripts\python.exe -I -c "import mcpshield; print(mcpshield.__version__)"
.venv\Scripts\python.exe -E -s MCPShield/tests/quick_check.py --json
```

The version must be `1.1.1rc7`. Read the JSON before sharing it. The check sends nothing to GitHub and exits nonzero on a mismatch.

| Observation | Expected |
| --- | --- |
| `passed` | true |
| `forwarded.read` and `forwarded.approved_write` | true |
| `forwarded.changed_recipient` and `forwarded.wrong_session` | false |
| `forwarded.replay` and `forwarded.reopened_ledger` | false |
| `race_forwarded` / `race_attempts` | 1 / 4 |

[Report a pass, mismatch or setup problem](https://github.com/Nullvora/MCPShield/issues/new?template=rc7_reproduction.yml). Use [private reporting](../SECURITY.md) for security findings. The fixture uses real guard handlers and in-memory pipes. It cannot establish that a downstream service enforces the same decision.

## Run the extended kit

For live child processes and a receiving resource, follow the [delegated authorization exercise](DELEGATION_TESTER_HANDOFF.md). For additional invocation tests, continue from the same parent directory on Linux or macOS.

```sh
.venv/bin/python -m pip install "pytest>=8,<10"
.venv/bin/python -m pip check
.venv/bin/python -I -m pytest -q MCPShield/tests/test_authorization.py
.venv/bin/python -E -s MCPShield/tests/benchmark_authorization.py
```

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

Keep the test count and first unexpected outcome with your reproduction. The benchmark is optional.

## Measure local overhead

[The benchmark](../tests/benchmark_authorization.py) alternates order within each pair. It uses 50 warm-up pairs and 500 measured pairs, one process, identical JSON, strict pinned policy, rate limiting disabled, in-memory stdio, no audit sink, pre-signed unique grants and a temporary SQLite file. perf_counter_ns spans handle_client including parsing, policy, lookup, verification, durable commit and the memory write. It excludes signing, setup, response processing, remote service latency and server work. Every iteration must forward.

One internal Linux x86_64 run with Python 3.12.16, cryptography 50.0.0 and SQLite 3.55.0 gave the following microseconds. The p95 uses nearest rank.

| Path | Median | p95 |
|---|---:|---:|
| Strict guard | 40.06 | 85.46 |
| Strict guard with grant | 397.84 | 590.85 |

Median paired increase was 355.94 µs. Storage, scheduling and real provider latency vary. These observations provide no production latency guarantee or independent assessment.

## Return evidence

Use the [rc7 report form](https://github.com/Nullvora/MCPShield/issues/new?template=rc7_reproduction.yml) for routine results. State the version, platform and observed forwarding counts. Include setup friction even if the test passes.

For suspected vulnerabilities use [private reporting](../SECURITY.md) or security@nullvora.com. Include a minimal synthetic reproducer, expected and actual forwarding counts, impact and environment. Remove secrets, raw customer arguments, grants and real identifiers. Keep vulnerability details out of public issues.

The first milestone is five independent testers. Count a tester once for an actual completed run, including a reproducible mismatch. Track setup blocks, maintainer runs, repeat submissions and CI separately.

## Separate provider run

The [Cedar wheel lab](../examples/cedar/README.md) adds 14 cases to the 35 above. It exercises a separate policy process, mutual TLS and an offline OpenSSL signer. [Internal evidence](../examples/cedar/internal-run.json) includes the tested revision, installed module hashes, versions and test names. The original timing table excludes the provider. A separate third-party reproduction is pending.

## Live SDK and identity exercise

The [Keycloak lab](../examples/identity/README.md) tests the real SDK stdio path with separate server and provider processes, logout and key replacement. Its round-trip samples include the online authorization costs. This optional Linux run is separate from the fast pytest suites.
