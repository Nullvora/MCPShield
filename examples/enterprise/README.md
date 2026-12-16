# Entra ID, network isolation and Sentinel

These are three separately configured boundaries. No account, Azure resource, approval, credential, subscription or ingestion is created by installing MCPShield.

## Reproduce without a tenant

Use a disposable Linux machine, Python 3.12, Bubblewrap and permission to create unprivileged user and network namespaces. From the PR checkout run

```sh
set -eu
git rev-parse HEAD
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install '.[entra]' pytest
python -I -m pytest -q tests/test_enterprise.py
python examples/identity/check_network.py
sha256sum -c examples/identity/SHA256SUMS
```

The seven tests sign fixtures with ephemeral RSA keys. Real guard calls use separately signed Ed25519 approvals, SQLite and memory pipes. An HTTP mock receives a blocked redirect, one grant consumption and a blocked replay. No token or recipient is sent to Microsoft. The network probe requires a reachable host listener, a distinct namespace, loopback as the only child interface and no child connection to the host listener. A sandbox startup error is a failed check. Do not suppress it or silently retry with shared networking.

## Trusted API host

This adapter accepts only delegated v2 access tokens for one public-cloud API and one client. Configure canonical lowercase UUIDs and one explicit delegated scope. Obtain the bearer token from the authenticated host request, never from MCP messages. Require sid. Clients missing that claim are unsupported. The principal digest covers tid and oid. Authorize that principal independently before returning any grant.

The operator must verify tenant-specific OpenID discovery and its signing keys over HTTPS, select only applicable public RSA signing keys, verify the effective key issuer against the tenant and pin the reviewed snapshot outside the child filesystem. Use a protected absolute path. Store a JSON object with issuer equal to https://login.microsoftonline.com/TENANT_UUID/v2.0, valid_until as an integer Unix deadline and keys as a list of reviewed public JWK objects with kid, use=sig, kty=RSA, n and e. If present, each key issuer must be the exact expanded tenant issuer. Never copy token-supplied keys or blindly accept a common key feed. Publish updates atomically after review. Remove retired keys. Expired, unreadable, missing or ambiguous trust data denies access. Rotation is operator-managed. The code makes no discovery requests.

```python
from mcpshield.proxy.entra import EntraSession
from mcpshield.proxy.authorization import Authorization

identity = EntraSession(tenant_id, api_id, client_id, "Reports.Send", snapshot_path, bearer)
principal, session = identity.authenticate()
auth = Authorization(principal, session, api_id, {"send_report": "to"},
                     pinned_ed25519_public_key, ledger, identity.protect(external_lookup))
```

Use auth in the [embedded guard](../../docs/INVOCATION_INTEGRITY.md) with strict reviewed pins. The wrapper checks identity before and after positive lookup. Issue grants expiring no later than the token and key snapshot. Authentication cannot establish user intent or immediate revocation. Enforce logout and session revocation in the host. Identity validation and approval signing use separate keys.

## Network boundary

The [SDK recipient](../identity/host.py) runs with mandatory Bubblewrap --unshare-net. The trusted Cedar process explicitly retains networking for its local TLS service. This is a Linux lab launcher, not a global CLI sandbox. Do not pass sockets, secrets or network proxies through mounted paths or stdio. The check does not certify arbitrary servers or network policies.

## Azure Monitor and Sentinel

Use an existing approved public Azure workspace connected to Sentinel. Configure a direct-ingestion rule with stream Custom-MCPShield_CL, matching custom table MCPShield_CL, and columns TimeGenerated (datetime), Sequence (long), Decision (string). Use source as the transformation. Use the exact trusted ingestion hostname without scheme or path, and the immutable dcr- ID. Grant the exporter's separate managed identity Monitoring Metrics Publisher on that rule only. Ingestion may incur charges. Do not activate until authorized.

An operator-controlled worker can send a batch of at most 500 trusted records from a verified closed audit snapshot. Retain local evidence and manage checkpoints separately. Do not use a user's API token as a monitoring credential.

```python
from mcpshield.sentinel import SentinelExport

exporter = SentinelExport(configured_ingestion_host, immutable_rule_id)
count = exporter.upload(records, lambda scope: managed_identity.get_token(scope).token)
```

Only Blocked and GrantConsumed are exported. No arbitrary tool names, arguments, reasons, session IDs, user identities or record hashes are copied. Sequence is local to a log and cannot deduplicate across deployments. GrantConsumed precedes final dispatch and can be followed by a denial. HTTP 204 confirms API acceptance only. Verify table arrival separately. The caller handles lost acknowledgements, rate limits and potential duplicates. Keep export off the dispatch path.

```kusto
MCPShield_CL
| where TimeGenerated > ago(24h)
| summarize Events=count() by Decision, bin(TimeGenerated, 5m)
| order by TimeGenerated desc
```

Before claiming live interoperability, repeat tenant sign-in, wrong client, retired key and logout checks with authorized test identities. Compare approved synthetic ingestion counts to a scoped KQL query and confirm no sensitive fields. Record the tested revision, environment and any differences. Report security issues through [private disclosure](../../SECURITY.md).

## Design references

- [Microsoft claims validation](https://learn.microsoft.com/en-us/entra/identity-platform/claims-validation)
- [Access tokens and issuer validation](https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens)
- [Azure Monitor ingestion](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/logs-ingestion-api-overview)
- [Bubblewrap namespace options](https://manpages.debian.org/testing/bubblewrap/bwrap.1.en.html)
