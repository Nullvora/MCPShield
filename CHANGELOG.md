# Changelog

## Unreleased — research branch only

- Measure the predeclared data-domain decision matrix against observed local stdio resource effects, with matched positive controls, audit evidence and separate call round-trip distributions. Not part of the published rc7 release.

## 1.1.1rc7 — 2026-12-16 (experimental prerelease)

- Add optional detached Ed25519 signatures over exact reviewed lock bytes. Signed proxy startup verifies the same parsed snapshot before launching the server.
- Add opt-in invocation-bound signed grants with authenticated host context, definition and full-argument binding, expiry and durable single-use consumption.
- Add an optional PostgreSQL TLS ledger and a distributed LangGraph reproduction, and Entra identity, restricted network and Sentinel projection labs.
- Add signed delegated chains with root/session/actor binding, ancestor revocation and shared budgets; fail closed on uncertain consumption.
- Exercise a signed reviewed lock, real MCP stdio subprocess, authenticated loopback resource, synthetic payment idempotency and HMAC audit evidence in the integrated LangGraph lab.
- Preserve strict reviewed pins and the trust boundaries: external issuer/key custody, OS restrictions, resource credentials, transactional resource enforcement, recovery and independent assessment remain explicit operator responsibilities. The preview is not production-stable.
- Test the exact source candidate in CI; build and checksum the wheel and source distribution. PyPI publication remains separately gated. See [independent tester handoff](docs/DELEGATION_TESTER_HANDOFF.md).

## 1.1.1rc6 — 2026-12-13 (candidate)

- Require complete, bounded cursor chains for lock-backed tool inspection; reject stale or ambiguous sequences. Pinned calls before terminal pagination are no longer permitted.
- Add directional triage for declared safety-hint changes and top-level input/schema drift, including heuristic destination-field signals. Risk labels do not expand trust or establish actual server behavior.
- Add offline `review-lock` with exact snapshot digests, structured evidence and an explicitly opt-in unredacted local comparison; preserve input locks and require separate approval.
- Run both internal synthetic benchmark workflows on code-change pull requests. No independent detection-accuracy claim.
- Document community feedback and early-adopter evaluation. No new telemetry, autonomous refresh, signed provenance or behavioral attestation.

Public PyPI installation remains on rc5 until rc6 artifacts are separately published and verified.

## 1.1.1rc5 — 2026-12-07 (candidate)

- Fix the report-written confirmation on legacy-encoded consoles, including Windows: use an ASCII status marker and escape unrepresentable display-path characters. Report contents, machine-readable output and proxy streams remain unchanged. Add a strict cp1252 subprocess regression.

## 1.1.1rc4 — 2026-12-07 (distribution candidate)

- Use the proposed Nullvora-qualified Python distribution name `nullvora-mcpshield` while preserving `mcpshield` imports and command-line interface.
- Prepare a manual, gated PyPI Trusted Publishing workflow for verified GitHub release artifacts. No registry ownership or availability is assumed.

## 1.1.1rc3 — 2026-12-07 (candidate)

- Record baseline-relative full-definition hashes and privacy-preserving field deltas for each changed observation, including repeated cosmetic changes and returns to baseline.
- Add verified multi-session drift JSONL export and explicit reviewed-lock approval to a new file.
- Existing lock paths are no longer overwritten by the pin CLI; prepare candidates separately.
- Add incremental poisoning, privacy, tampering and approval regression tests.

## 1.1.1rc2 — 2026-12-06 (source prerelease candidate)

- Add experimental opt-in adaptive runtime pinning: narrowly normalize ASCII title padding to the exact reviewed title; keep description, schema and other metadata changes blocked for review.
- Add optional demand-driven pin inspection expiry and reject stale in-flight listings after cache invalidation.
- Add regression coverage, reject ambiguous lock-backed tool listings, synchronize pin-cache state, and clarify the open-source boundary.
- Add CI-gated GitHub prerelease packaging and isolated wheel installation checks.

## 1.1.1rc1 — 2026-10-05 (unpublished review candidate)

- Fail closed on invalid/unsupported JSON-RPC and inspection errors; bound frames
  and pending requests, reject duplicate IDs and shut down stuck children.
- Validate policy modes/types; check every URL in an argument; require lock-backed
  definitions before calls and invalidate them after list-change notifications.
- Deny modern sampling requests consistently and preserve monitor-mode output.
- Make argument previews opt-in for audit and OTLP; avoid logging launch arguments;
  remove the audit key from child environment; create private, session-specific logs.
- Return exit code 2 for incomplete scans even with `--fail-on none`.
- Bound the telemetry queue and tolerate non-object audit records in verification/viewing.
- Gate publishing on CI, tag/version agreement and explicit repository enablement;
  add product-feedback form, launch plan, architecture review and known limitations.

Breaking behavior: invalid policy files now fail, invalid JSON-RPC is withheld,
lock-backed calls need prior `tools/list`, and default audit filenames include a
unique suffix. Publishing and container availability must not be assumed.

All notable changes to MCPShield are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/)
and the project uses [Semantic Versioning](https://semver.org/).

## [1.1.0] — 2026-09-24

Agent-activity observability: see what every agent session actually did, in the tools you already use.

### Added
- **OpenTelemetry export from the runtime guard** (`mcpshield proxy --otlp-endpoint URL`, `--otlp-header k=v`, or the
  standard `OTEL_EXPORTER_OTLP_(TRACES_)ENDPOINT` / `OTEL_EXPORTER_OTLP_HEADERS` / `OTEL_SERVICE_NAME` variables). OTLP/HTTP
  JSON, batched in a background thread, no OpenTelemetry SDK dependency; export failures never affect the proxied session.
- Span model following the OpenTelemetry GenAI + MCP semantic conventions: `mcp.session <server>` root span,
  `execute_tool <tool>` per `tools/call` (`gen_ai.operation.name`, `gen_ai.tool.name`, `mcp.method.name`,
  `mcp.protocol.version`, `gen_ai.agent.name`, `network.transport`), `tools/list` spans, and `mcpshield.*` security
  attributes (decision, reasons, tool capabilities, hidden tools). Blocked and failed calls get an error status.
- **W3C trace-context propagation**: a `traceparent` in the request `_meta` (MCP 2026-07-28) makes the tool span a child
  of the agent's own trace.
- **Lethal-trifecta session alert**: the guard tracks which capability classes a session has actually exercised and emits
  an `alert` audit event and span event the first time private-data access, untrusted content and an outbound channel
  combine.
- `tool_result` audit events (duration, error state, capabilities) and a `session` id on every audit record.
- **`mcpshield trace`**: offline per-session timelines from audit logs, `--summary`, `--alerts`, `--session`, `--json`,
  and a self-contained `--html` activity report. Verifies each log's hash chain first and exits 1 on tampering.
- `--capture-args` opt-in for exporting (secret-redacted) tool arguments.
- docs/OBSERVABILITY.md.

## [1.0.0] — 2026-09-24

First public release. Consolidates the earlier internal prototypes (v0.1 scanner, "Production Ready" module set and
the v1.0.0 "complete/production/launch" builds) into one tested package.

### Added
- **Config audit** for 10 MCP clients (Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Gemini CLI, Codex CLI,
  Zed, Cline, Amazon Q), JSONC and TOML aware; `discover` inventory (shadow MCP).
- **Agent-settings rules**: `enableAllProjectMcpServers`, repository hooks, API base-URL overrides, auto-approve flags.
- **Supply chain**: package extraction for npx/bunx/pnpm dlx/uvx/pipx/docker; curated, source-verified advisory data
  (mcp-remote, MCP Inspector, TypeScript & Python SDKs, filesystem & git servers, Figma, Kubernetes …), known-malicious
  packages (postmark-mcp), typosquat detection.
- **Dual-era live client** supporting the stateless MCP 2026-07-28 protocol (`server/discover`, per-request `_meta`)
  with fallback to `initialize`-based revisions; stdio, Streamable HTTP, legacy SSE.
- **Tool-metadata analysis**: tool poisoning, full-schema poisoning, ASCII smuggling (decoded), zero-width/bidi/ANSI,
  exfiltration parameters, shadowing, collisions, misleading annotations, `x-mcp-header` validation, lethal-trifecta analysis.
- **HTTP probes**: anonymous access, Origin/DNS-rebinding, CORS, TLS, RFC 9728 metadata, PKCE S256, RFC 9207, SSRF-prone
  OAuth metadata, legacy session IDs, verbose errors.
- **Pinning** (`pin`, `verify`, `scan --lock`) for rug-pull detection.
- **Runtime guard** (`proxy`, `wrap`, `init-policy`) with YAML policy, DLP redaction, sampling denial and a
  hash-chained, HMAC-signable audit log (`audit verify`).
- Reports: console, JSON, SARIF 2.1.0, HTML (CSP-locked, fully escaped), Markdown; baselines; allowlists.
- GitHub Action, pre-commit hook, Dockerfile, CI (Linux/macOS/Windows × Python 3.10–3.13), release workflow.
- 60 rules mapped to OWASP MCP Top 10, OWASP Agentic Top 10 and CWE; generated rule catalogue.

### Fixed (vs. prototypes)
- Removed findings that were emitted unconditionally for every target (prototype v1 engine).
- Corrected CVE attributions: CVE-2026-22252 (a LibreChat issue) no longer mapped to MCP SDKs; CVE-2025-49596 correctly
  attributed to MCP Inspector; fictional "SDK < 1.3.1" thresholds replaced with real fixed versions.
- Fixed broken packaging (`setuptools.backends.legacy` build backend, stray root `__init__.py`, duplicate `scanner/` trees,
  modules importing classes that did not exist).
- Removed the hardware-fingerprint "licensing" module and unverifiable "14-jurisdiction legal" and economic-impact claims.

### Licensing
- Released under the **Apache License 2.0** (explicit patent grant, enterprise-friendly), with NOTICE and a trademark
  policy for the MCPShield/Nullvora names. Contributions via DCO sign-off.

### Security
- Static scans never execute code; live scans never call tools and refuse server-initiated requests.
- Probes do not follow OAuth metadata into private/link-local networks.
- Secret values are redacted in every output format.

### Cross-platform release follow-up (5 October 2026)
- Parse Windows stdio command lines with the native argument parser so backslashes and quoted paths survive.
- Make pin/verify fail with exit 2 on incomplete inspections or config errors; failed pinning preserves the existing lock.
- Reject verification of servers absent from the lock.
- Write the policy fixture as UTF-8 and add failure-path and Windows path regressions.
