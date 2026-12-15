# Cedar approval provider and reproducibility lab

This Linux lab runs a real Cedar decision engine through cedarpy in a separate process. An offline OpenSSL process signs a single fixed action and exits before the service starts. The provider has no issuance route. It returns the existing detached signature only if the request exactly matches the approval, its window is current, and Cedar permits it without evaluation errors.

The guard authenticates the provider over loopback TLS 1.3, checks the signature against a separately pinned issuer key and atomically spends the ID. The provider authenticates the guard certificate. The embedding application remains responsible for authenticating Alice and her session. The lab supplies synthetic identity values.

## Reproduce against the wheel

Use a disposable Linux x86_64 environment with Python 3.12, venv, Git and OpenSSL 3 on PATH. Review code before running. No cloud accounts, customer data or production credentials are needed. Package installation needs network access. All provider connections use 127.0.0.1.

```sh
git clone https://github.com/Nullvora/MCPShield.git
cd MCPShield
git checkout --detach f2e861dbc407c061b43a5b288c4e052a0479174c
work=$(mktemp -d)
python3.12 -m venv "$work/env"
. "$work/env/bin/activate"
python -m pip install build pytest -r examples/cedar/requirements.txt
python -m build --wheel --outdir "$work/dist"
python -m pip install "$work"/dist/*.whl 'cryptography>=43'
python -m pip check
python -I examples/cedar/reproduce.py > "$work/result.json"
cat "$work/result.json"
```

Expect 49 passes with zero skips. The runner checks a clean checkout and compares four installed modules to the source using SHA-256. It exits on test failure, missing cases or skips. Compare the revision, module hashes and case list against [the internal run](internal-run.json) on the PR branch. Dependency versions may differ. The reference JSON is stored in the documentation commit after the tested revision. It records one internal observation and is unsigned. Reproducing it in another environment adds evidence. Independent assessment requires a separate reviewer.

## Inspect the controls

| Control | Observable result |
|---|---|
| Separate signer | [OpenSSL fixture](offline_fixture.py) constructs canonical bytes without importing MCPShield. The private key lives only in a temporary directory during fixture generation. |
| Cedar decision | [Policy](reports.cedar) permits Alice's reports session for one action. Adding an explicit forbid, removing the permit or introducing a policy error withholds the write. Restoring policy permits the unused grant. |
| Trust boundary | Unexpected client or provider certificates, missing service, malformed or oversized replies and a slow peer fail closed. |
| Actual pipe | In test_real_provider_and_stdio the synthetic receiver reads only request ID 3. ID 2 changed the recipient and ID 4 replayed the approval. Listing remains simulated. |
| Replay | Four concurrent guard instances access the live provider. Exactly one forwards. The separate process race and restart test uses the original local fixture. |
| Revocation | Policy and approval files are reread on each lookup. Removing approval or changing policy stops subsequent successful retrieval. An in-flight decision cannot be recalled. |

## Adapter wiring

Use absolute paths from trusted configuration. The guard needs the provider certificate, its own TLS identity, the issuer public key, and its own persistent ledger. Never give the server child these credentials or access to the ledger. The provider needs server.crt, server.key and client.crt, the policy and the signed record. Its launch form is `python examples/cedar/provider.py PORT CREDENTIAL_DIRECTORY POLICY_FILE APPROVAL_FILE`. Port 0 selects an ephemeral port printed on startup. The tests generate disposable certificates and files. Use separate protected directories and OS identities outside the lab.

```python
from mcpshield.proxy.provider import TLSGrantLookup

lookup = TLSGrantLookup(port, provider_cert, client_cert, client_key, timeout=1.0)
```

Supply this lookup to the [trusted host](../../docs/INVOCATION_INTEGRITY.md). Pin the exact self-signed peer certificates out of band. The server certificate must cover IP 127.0.0.1. The adapter uses a fresh connection per lookup and a shared network deadline of at most five seconds. Local credential loading is outside that deadline. The newline-delimited JSON request contains the eight Binding fields, never raw arguments. The maximum request is 8192 bytes. The response is deny or four Grant fields with a hexadecimal signature, up to 1024 bytes including newline.

This reference service handles one record and one connection at a time. Lab processes share a user account. No OS separation, multi-tenant authorization, high availability, hosted identity federation or production key management has been validated. Service policy cannot authorize an unsigned action. The earlier guard benchmark excludes provider and TLS costs.
