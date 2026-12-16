# Keycloak, Cedar and MCP stdio integration

This disposable local exercise authenticates a synthetic user in a real Keycloak 26.8.2 realm using authorization code with S256 PKCE. The SDK client initializes and lists tools through the actual stdio guard. The recipient is a separate MCP Python SDK 1.30.0 server. No mail is sent.

## Reproduce on Linux x86_64

Use Python 3.12, Java 21, OpenSSL 3, curl, and /usr/bin/bwrap with unprivileged user, PID, IPC, network and mount namespaces available. Use a disposable machine with no sensitive files under /usr or the Python installation. The script fails if the sandbox cannot start. Allow disk space for a fresh Keycloak extraction. Use the PR checkout and run from its root.

```sh
set -eu
work=$(mktemp -d)
python3.12 -m venv "$work/host"
python3.12 -m venv "$work/child"
kit=examples/identity
curl -fLsS https://github.com/keycloak/keycloak/releases/download/26.8.2/keycloak-26.8.2.tar.gz -o "$work/kc.tar.gz"
"$work/host/bin/pip" install -c "$kit/requirements.lock" '.[authorization]' mcp==1.30.0
"$work/child/bin/pip" install -c "$kit/requirements.lock" mcp==1.30.0 cedarpy==4.12.2
"$work/host/bin/pip" check
"$work/child/bin/pip" check
git rev-parse HEAD
sha256sum -c "$kit/SHA256SUMS"
"$work/host/bin/python" "$kit/run.py" "$work/kc.tar.gz" "$work/child" > "$work/result.json"
cat "$work/result.json"
```

The runner verifies the archive SHA-256 against the [upstream release](https://github.com/keycloak/keycloak/releases/tag/26.8.2) before extracting. A new temporary realm, random credentials, ephemeral HTTPS certificates and the SQLite ledger are removed on normal exit. The SDK and host environments remain in the work directory. Never reuse the lab login helper or test signer for production.

## What to check

1. The host exchanges the login code and sends the bearer token only to the configured HTTPS Keycloak introspection endpoint. A digest of issuer and subject identifies the principal. The session is the returned sid. The host requires active status, issuer, client, authorized party, bearer type, audience and time bounds.
2. A fixed synthetic read returns a different recipient. The client supplies it to send_report. The guard must withhold that write. Every permitted write uses a separately prepared fixed approval. No tool can request issuance.
3. The guard introspects before Cedar retrieval and again after a positive response. Cedar receives only the binding over mutually authenticated TLS. The guard verifies Ed25519 and commits the ID to the shared ledger before sending the call. The recipient appends an event for every write attempt, including an unexpected argument object.
4. Replay must fail. The host restarts with the same ledger and a replacement public key. An unused old-key grant must fail and a new-key grant must pass. Keycloak logout must return 204, subsequent introspection must reject the session and the next fresh grant must fail.
5. Expect 106 write events, four guard denials and zero occurrences of the selected token, secret, session and recipient canaries in guard audit records. An invalid result aborts the run. These checks concern only the observed synthetic boundary.

## Evidence and performance

[Internal results](internal-run.json) contain the 100 raw SDK round-trip times in milliseconds after five warmups. One further successful call verifies rotation. The Linux x86_64 Python 3.12.16 run on 2026-12-15 measured 20.549 ms median and 27.718 ms nearest-rank p95. Time spans each awaited SDK call including both online introspections, Cedar over mutual TLS, signature verification, SQLite, audit, server file append and response. Setup, grant generation, record selection and logout are excluded. There is no paired unprotected control in this run. These numbers measure total latency on one machine.

[Dependency scan](dependency-audit.json) covers 36 installed third-party Python dependencies in the combined host and child environments. To repeat, run `pip-audit --disable-pip --no-deps -r examples/identity/requirements.lock` in a separate tooling environment. The version list constrains resolution but does not pin wheel hashes. The scan excludes Java components, base OS, build tools and the local project. Review advisories again before deployment.

## Operational limits

- The test harness controls fixture signing, credentials and the SDK client. It prepares only fixed test vectors. An actual deployment needs an independent issuer, approval UI or equivalent authority, secure storage and a trusted host that never exposes its credentials to the model.
- Bubblewrap separates filesystem views, PID, user and IPC namespaces, clears environment variables and drops capabilities. The SDK recipient now requires its own network namespace. The Cedar provider still shares host networking for loopback TLS. Run `python examples/identity/check_network.py` from the venv to verify the recipient boundary. The historical timing run predates this change. A compromised host or relay via an allowed channel remains outside this test. The writable event file is a test observation and can be altered by the recipient.
- Keycloak runs in development mode on loopback. The lab sends requests over HTTPS. Do not expose its development listeners. Introspection uses two-second HTTPX operation timeouts and a 64 KiB response limit. There is no hard end-to-end identity deadline. Logout after the last check cannot retract a write. Only mapped tools require a current session.
- The example demonstrates manual key replacement and restart. Stop all guards accepting the retired key before treating rotation as complete. Keep the ledger. No automatic key refresh, multi-host replay protection, production tenant assessment or independent review is implied.

## Reviewer record

Record revision, module hash check, OS, Python, Java, OpenSSL, SDK version, filesystem, counts, median, p95, observed discrepancies and whether any input was changed. Keep raw audit records and credentials private. Use [private reporting](../../SECURITY.md) for vulnerabilities. The test output is unsigned. A second run by the same team is internal replication.
