# Runtime guard (`mcpshield proxy`)

The guard inspects newline-delimited JSON-RPC traffic between an MCP client and a local server. Policy decisions feed audit logs and optional telemetry.

## Usage

```bash
mcpshield proxy [--policy policy.yaml] [--lock mcpshield.lock] [--audit-log path] [--name NAME] [--monitor] \
                [--otlp-endpoint URL] [--otlp-header k=v] [--capture-args] -- <command> [args…]
```

- `--monitor` logs decisions without blocking — use it for a week to tune the policy, then switch to `enforce`.
- `--lock` hides any tool whose definition differs from the pinned one (rug pull). With `tools.require_pinned: true`
  new, unreviewed tools are hidden as well.
- Set `MCPSHIELD_AUDIT_KEY` to HMAC-sign every record; `mcpshield audit verify <log>` checks chain and signatures.
- `--otlp-endpoint` (or `OTEL_EXPORTER_OTLP_ENDPOINT`) streams the session as OpenTelemetry traces; `mcpshield trace`
  shows it locally. See [OBSERVABILITY.md](OBSERVABILITY.md).

## Policy reference

`mcpshield init-policy` writes an annotated file. Keys:

| Key | Default | Meaning |
|---|---|---|
| `mode` | `enforce` | `enforce` blocks; `monitor` only logs |
| `block_severity` | `high` | hide tools whose *definition* has a finding at/above this severity |
| `tools.deny` / `tools.allow` | `[]` | glob patterns; `allow` (if set) is exclusive |
| `tools.require_pinned` | `false` | with `--lock`, hide tools not in the lock file |
| `tools.pinning_mode` | `strict` | `adaptive` optionally restores the exact reviewed title for a narrowly defined ASCII padding change; all other changes require review |
| `tools.max_pin_age_seconds` | `0` | 0 disables expiry; 1–86400 requires a fresh observed listing before calls |
| `arguments.deny_paths` | SSH/cloud/kube/docker creds, `.env`, MCP configs, `/etc/shadow` … | glob paths (added to built-ins) |
| `arguments.deny_hosts` | cloud metadata hosts | added to built-ins |
| `arguments.deny_private_networks` | `true` | block URLs to RFC 1918, loopback, link-local, `.internal`/`.local` |
| `arguments.deny_patterns` | `rm -rf /`, `curl … | sh`, `/dev/tcp`, fork bomb … | regexes (added to built-ins) |
| `arguments.max_bytes` | `200000` | maximum serialised argument size |
| `results.redact_secrets` | `true` | mask tokens/keys/private keys in tool output |
| `results.block_injection` | `false` | withhold tool output containing high-severity injection language |
| `rate_limits.default_per_minute` / `per_tool` | `120` / `{}` | sliding-window call limits |
| `sampling` | `deny` | refuse `sampling/createMessage` from the server |

Blocked calls return a normal MCP tool result with `isError: true` so the model understands what happened.

## Audit record example (with `--capture-args`)

```json
{"seq":6,"ts":"2026-09-24T12:57:05.330+00:00","event":"tool_call","server":"fetch","session":"3f9a1c…","tool":"fetch_url",
 "arguments":"{\"url\": \"http://169.254.169.254/latest/meta-data/\"}","decision":"block",
 "reasons":["URL host '169.254.169.254' is denied (cloud metadata / denylist)"],"prev":"e1ee…","hash":"39b4…"}
```

Every record carries the `session` id (also the OpenTelemetry trace id of the session).
Events: `proxy_start`, `tools_listed`, `tool_hidden`/`tool_flagged`, `tool_call`, `tool_result` (duration, error,
capabilities), `alert` (e.g. `lethal_trifecta`), `result_redacted`, `result_injection`, `server_request`, `tools_list_changed`, `input_required`, `guard_error`, `proxy_stop` (with counters).
Ship the JSONL to your SIEM with any file forwarder (Splunk UF, Vector, Fluent Bit).

## Limits

The guard is stdio-only in this release (remote servers: use `scan --live` probes today; an HTTP reverse-proxy mode is on the
roadmap). It inspects what crosses the protocol boundary — it is not a sandbox. Combine it with OS/container isolation
for servers that execute code.

## Release candidate behavior changes

Malformed/unsupported frames and inspection failures are withheld, including in
monitor mode. The guard rejects legacy JSON-RPC batches and caps each frame at
4 MiB. Pinning requires a matching server name and prior tool listing. Modern
sampling input requests follow the same deny policy as legacy sampling. Monitor
mode does not redact valid results. Argument logging/export is opt-in with
`--capture-args`. Default audit files are unique per session; explicit paths must
have one writer. See [LIMITATIONS.md](LIMITATIONS.md) before deployment.

## Adaptive pinning (experimental, opt-in)

```yaml
tools:
  require_pinned: true
  pinning_mode: adaptive
  max_pin_age_seconds: 300
```

Use with a reviewed `--lock` file. Strict mode remains the default. Adaptive mode compares the complete stored definition, checks its original digest, and accepts only a single-line simple ASCII title differing in trailing spaces, replacing it with the exact reviewed title before the client sees it. Descriptions (including whitespace), schemas, annotations, unknown metadata and missing or inconsistent baselines remain blocked in enforce mode. The baseline is never automatically rewritten. The existing offline `verify` command remains strict with its original digest scope. Monitor mode logs decisions without modifying valid messages. Cosmetic events are deduplicated for up to 1024 distinct tool/digest pairs per session.

Revalidation is demand-driven, not background polling: after expiry, calls are blocked in enforce mode until the client requests and receives a fresh `tools/list`. First-page requests and list-change notifications invalidate the cache; stale in-flight list responses cannot re-establish it. Concurrent listings may require retrying. This does not detect unchanged metadata with altered server behavior, eliminate races after inspection, attest server code, or replace process isolation. Use an independently reviewed new lock to approve changes; never blindly repin an untrusted server.

Lock-backed listings reject duplicate or malformed names and limit a listing generation to 4,096 inspected definitions. Duplicate names across pages are denied. A fresh first-page listing can restore a previously denied tool only after rechecking it against policy and the reviewed baseline. This is not a complete pagination state machine; clients must use valid cursors and should retry after invalidation. The pin-cache lock makes inspection and invalidation coherent but cannot eliminate races between a decision and server execution.

## Drift evidence

See [Drift Intelligence](DRIFT_INTELLIGENCE.md) for baseline-relative hashes, privacy-preserving field deltas, per-observation evidence, verified cross-session export and explicit lock approval. Configure `tools.drift_evidence: fields` (default) or `hashes`. Raw tool definitions are not included in the new audit events.

## Protected calls in embedded Python hosts

Install the authorization extra and follow the [host and issuer contract](INVOCATION_INTEGRITY.md). Authorization requires enforce mode, strict required pins, a full reviewed lock and disabled argument capture. Protected requests accept exactly jsonrpc, id, method and params, with only name and arguments inside params. Extra metadata including _meta is rejected. Clients requiring it need a separate compatibility review. Each mapped destination must be a nonblank top-level string.

Complete tools/list first. Denials precede lookup. The guard reserializes protected calls from parsed values before forwarding. A grant_consumed audit event records a committed spend. A tool_call allow decision indicates a forwarding attempt only. Denial reasons are generic in authorization mode to avoid leaking arguments. Do not put credentials in tool names, server names or process arguments.

## Keycloak-backed session checks

The [identity lab](../examples/identity/README.md) shows the trusted host passing KeycloakSession.authenticate() results to Authorization and wrapping TLSGrantLookup with KeycloakSession.protect(). Both steps are necessary. Only mapped tools receive the online checks. Pass an absolute child executable path. With authorization configured the child now starts with only explicitly supplied environment entries, excluding MCPSHIELD_AUDIT_KEY. Ordinary proxy mode retains its existing environment behaviour. Never pass identity secrets through child environment options.

### Shared authorization ledger

An embedded host can pass a [PostgreSQL ledger](../examples/distributed/README.md) to Authorization. Every guard accepting the same grants must use the same durable primary and ledger ID. The CLI does not configure database access. Keep the DSN, client keys and approval credentials outside the child environment and graph state.

## Experimental delegated authorization

See [the delegated authorization security contract and reproduction guide](DELEGATED_AUTHORIZATION.md). It is an experimental embedded-host feature in the rc7 source prerelease candidate, not a production-stable control. A signed chain and atomic ledger govern protected guard dispatch, not unrestricted downstream effects. The trusted issuer, resource credentials, resource-side enforcement, ledger recovery and independent end-to-end integration remain explicit trust boundaries.
