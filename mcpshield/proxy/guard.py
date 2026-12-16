# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Nullvora Inc.
"""``mcpshield proxy`` — a transparent stdio guard between an MCP client and a server.

    client  <—stdio—>  mcpshield proxy  <—stdio—>  real MCP server

What it enforces (see :mod:`mcpshield.proxy.policy`):

* **tools/list**  – hides poisoned tools (tool-poisoning checks), tools changed since pinning (rug pull),
  and tools outside the allow/deny lists.
* **tools/call**  – blocks calls to hidden/denied tools, sensitive paths, cloud-metadata/private URLs,
  dangerous command patterns, oversized arguments and rate-limit violations.
* **results**     – redacts secrets (DLP) and optionally blocks results containing prompt-injection payloads.
* **sampling**    – refuses server-initiated LLM sampling requests unless allowed.
* **audit**       – every decision is written to a hash-chained, optionally HMAC-signed JSONL audit log.

Accepts individual JSON-RPC objects over newline-delimited stdio; legacy batches are rejected.
"""

from __future__ import annotations

import json
import subprocess
import time
import sys
import threading
from typing import IO, Any, Optional

from mcpshield.auditlog import AuditLog
from mcpshield.checks import capabilities as caps
from mcpshield.checks.text import SECRET_PATTERNS, analyse_text
from mcpshield.checks.tool_checks import check_tool
from mcpshield.drift import evidence as drift_evidence
from mcpshield.models import ServerInventory, Severity
from mcpshield.pinning import classify_tool_change, tool_digest
from mcpshield.proxy.authorization import Authorization, Grant
from mcpshield.proxy.delegation import DelegatedAuthorization
from mcpshield.proxy.governance import DataGovernance
from mcpshield.proxy.policy import Policy, argument_digest
from mcpshield.proxy.workload import WorkloadSession
from mcpshield.telemetry import NullExporter, Span, new_span_id, new_trace_id, parse_traceparent

BLOCK_PREFIX = "⛔ Blocked by MCPShield policy"
PIN_LIST_TIMEOUT = 60.0
PIN_LIST_MAX_PAGES = 128
PIN_CURSOR_MAX_LENGTH = 4096


def redact_secrets(value: Any) -> tuple[Any, list[str]]:
    found: list[str] = []

    def _r(s: str) -> str:
        for name, rx in SECRET_PATTERNS:
            if rx.search(s):
                found.append(name)
                s = rx.sub(f"[REDACTED:{name}]", s)
        return s

    def walk(v: Any) -> Any:
        if isinstance(v, str):
            return _r(v)
        if isinstance(v, list):
            return [walk(x) for x in v]
        if isinstance(v, dict):
            return {k: walk(x) for k, x in v.items()}
        return v

    return walk(value), sorted(set(found))


def _result_text(result: dict[str, Any]) -> str:
    parts: list[str] = []
    for item in result.get("content") or []:
        if isinstance(item, dict):
            if item.get("type") == "text":
                parts.append(str(item.get("text", "")))
            elif item.get("type") == "resource" and isinstance(item.get("resource"), dict):
                parts.append(str(item["resource"].get("text", "")))
    if result.get("structuredContent") is not None:
        parts.append(json.dumps(result["structuredContent"], ensure_ascii=False))
    return "\n".join(parts)


class StdioGuard:
    def __init__(self, command: str, args: list[str], policy: Policy, audit: Optional[AuditLog] = None,
                 lock: Optional[dict[str, Any]] = None, server_name: str = "server",
                 stdin: Optional[IO[bytes]] = None, stdout: Optional[IO[bytes]] = None, env: Optional[dict[str, str]] = None,
                 exporter: Any = None, capture_arguments: bool = False, *,
                 authorization: Authorization | DelegatedAuthorization | None = None,
                 governance: DataGovernance | None = None,
                 workload: WorkloadSession | None = None):
        if authorization is not None:
            if type(authorization) not in (Authorization, DelegatedAuthorization):
                raise ValueError("invalid authorization configuration")
            if not policy.enforce or not policy.require_pinned or policy.pinning_mode != "strict" or not lock:
                raise ValueError("authorization requires enforcement and strict required pins")
            if capture_arguments or not server_name.strip():
                raise ValueError("authorization requires a named server and argument capture disabled")
            pins = lock.get("servers", {}).get(server_name, {}).get("tools", {})
            for name in authorization.destinations:
                definition = pins.get(name, {}).get("definition")
                if not isinstance(definition, dict) or definition.get("name") != name or tool_digest(definition) != pins[name].get("digest"):
                    raise ValueError("authorization requires complete reviewed pins")
        if governance is not None:
            if type(governance) is not DataGovernance or not policy.enforce or not policy.require_pinned or policy.pinning_mode != "strict" or not lock:
                raise ValueError("data governance requires strict enforced pins")
            if capture_arguments or policy.allow_sampling:
                raise ValueError("data governance requires argument capture and sampling disabled")
            configured_pins = lock.get("servers", {}).get(server_name, {}).get("tools", {})
            governance.validate_pins(server_name, configured_pins)
            for tool in configured_pins:
                if governance.requires_grant(server_name, tool) and (
                        authorization is None or tool not in authorization.destinations):
                    raise ValueError("data contract requires an invocation grant for this tool")
            if authorization is not None:
                root = authorization.origin_session if isinstance(authorization, DelegatedAuthorization) else authorization.session
                if governance.principal != authorization.principal or governance.root_session != root:
                    raise ValueError("authorization and data governance contexts differ")
                if governance.ledger is not None and (
                        not isinstance(authorization, DelegatedAuthorization)
                        or authorization.origin_actor != governance.ledger.binding.origin_actor
                        or authorization.run_digest != governance.ledger.binding.digest):
                    raise ValueError("durable governance requires run-bound delegation")
        if isinstance(authorization, DelegatedAuthorization) and authorization.run_digest is not None and (
                governance is None or governance.ledger is None):
            raise ValueError("run-bound grants require durable governance")
        if governance and governance.ledger and governance.ledger.binding.workload_profile and workload is None:
            raise ValueError("signed run requires workload verification")
        if workload is not None:
            if (type(workload) is not WorkloadSession or not isinstance(authorization, DelegatedAuthorization)
                    or governance is None or governance.ledger is None):
                raise ValueError("workload verification requires durable delegated governance")
            workload.verify(governance.ledger.binding, authorization)
        self.workload = workload
        self.governance = governance
        self.authorization = authorization
        if policy.mode not in ("enforce", "monitor"):
            raise ValueError("policy mode must be enforce or monitor")
        if policy.drift_evidence not in ("fields", "hashes"):
            raise ValueError("invalid drift evidence mode")
        if policy.pinning_mode not in ("strict", "adaptive"):
            raise ValueError("invalid pinning mode")
        if type(policy.max_pin_age_seconds) is not int or not 0 <= policy.max_pin_age_seconds <= 86400:
            raise ValueError("invalid pin freshness interval")
        if (policy.pinning_mode == "adaptive" or policy.max_pin_age_seconds) and not lock:
            raise ValueError("adaptive pinning and pin freshness require a lock file")
        if policy.require_pinned and not lock:
            raise ValueError("tools.require_pinned requires a lock file")
        if lock is not None and server_name not in lock.get("servers", {}):
            raise ValueError("server name is missing from lock file; use --name to select the pinned server")
        self.command = command
        self.args = args
        self.policy = policy
        self.audit = audit
        self.lock = lock
        self.server_name = server_name
        self.stdin = stdin or sys.stdin.buffer
        self.stdout = stdout or sys.stdout.buffer
        self.env = env
        self.proc: Optional[subprocess.Popen[bytes]] = None
        self.pending: dict[Any, tuple[str, dict[str, Any]]] = {}
        self.hidden_tools: dict[str, str] = {}
        self._out_lock = threading.Lock()
        self._in_lock = threading.Lock()
        self._inv = ServerInventory(name=server_name, target="proxy", transport="stdio")
        self.stats = {"calls": 0, "blocked": 0, "hidden_tools": 0, "redactions": 0, "injections": 0, "alerts": 0}
        # --- agent-activity observability
        self.exporter = exporter or NullExporter()
        self.capture_arguments = capture_arguments
        self.session_id = new_trace_id()          # also the OpenTelemetry trace id of the session span
        self.session_span_id = new_span_id()
        self.session_start_ns = time.time_ns()
        self.protocol_version = ""
        self.client_info: dict[str, Any] = {}
        self.calls: dict[Any, dict[str, Any]] = {}
        self.tool_defs: dict[str, dict[str, Any]] = {}
        self.pin_checked_at: dict[str, float] = {}
        self.pin_generation = 0
        self.pin_list_started: Optional[float] = None
        self.pin_list_complete = False
        self.pin_page_inflight = False
        self.pin_next_cursor: Optional[str] = None
        self.pin_seen_cursors: set[str] = set()
        self.pin_pages = 0
        self._pin_lock = threading.RLock()
        self.pin_audit_seen: set[tuple[str, str]] = set()
        self.pin_last_observed: dict[str, str] = {}
        self.session_caps: dict[str, list[str]] = {}
        self.alerted: set[str] = set()

    # ------------------------------------------------------------------ io
    def _log(self, event: str, **fields: Any) -> None:
        if self.audit:
            if self.governance and event in ("tool_call", "grant_consumed", "tool_result"):
                fields.update(self._governance_attrs())
            self.audit.write(event, server=self.server_name, session=self.session_id, **fields)

    def _to_client(self, obj: Any = None, raw: Optional[bytes] = None) -> None:
        data = raw if raw is not None else (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        with self._out_lock:
            self.stdout.write(data)
            self.stdout.flush()

    def _to_server(self, obj: Any = None, raw: Optional[bytes] = None) -> None:
        assert self.proc and self.proc.stdin
        data = raw if raw is not None else (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        with self._in_lock:
            stream = self.proc.stdin
            if getattr(stream, "closed", False):
                return
            try:
                # Unbuffered pipes can accept only a prefix. Never resend that prefix.
                remaining = memoryview(data)
                while remaining:
                    written = stream.write(remaining)
                    if written is None or written <= 0:
                        raise OSError("server pipe stopped accepting data")
                    remaining = remaining[written:]
                stream.flush()
            except OSError:
                # A partial frame cannot safely share a pipe with a subsequent request.
                try:
                    stream.close()
                except (AttributeError, OSError):
                    pass
                self._log("guard_error", direction="server", error="server write failed")

    def _decode(self, raw: bytes) -> dict[str, Any]:
        if len(raw) > 4 * 1024 * 1024:
            raise ValueError("JSON-RPC frame exceeds 4 MiB")
        def invalid_constant(value: str) -> None:
            raise ValueError("non-finite JSON number")
        def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            obj: dict[str, Any] = {}
            for key, value in pairs:
                if key in obj:
                    raise ValueError("duplicate JSON object key")
                obj[key] = value
            return obj
        msg = json.loads(raw, parse_constant=invalid_constant, object_pairs_hook=unique_object)
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            raise ValueError("expected a JSON-RPC 2.0 object; batches are unsupported")
        if "id" in msg and (type(msg["id"]) not in (str, int)):
            raise ValueError("request ID must be a string or integer")
        if "method" in msg:
            if not isinstance(msg["method"], str) or not msg["method"]:
                raise ValueError("method must be a nonempty string")
            params = msg.get("params", {})
            if not isinstance(params, dict):
                raise ValueError("params must be an object")
            if "_meta" in params and not isinstance(params["_meta"], dict):
                raise ValueError("_meta must be an object")
            if msg["method"] == "tools/call":
                if "id" not in msg or not isinstance(params.get("name"), str) or not params["name"]:
                    raise ValueError("tools/call requires an ID and tool name")
                if not isinstance(params.get("arguments", {}), dict):
                    raise ValueError("tool arguments must be an object")
        elif "id" not in msg or ("result" in msg) == ("error" in msg):
            raise ValueError("invalid JSON-RPC response")
        return msg

    def _reject(self, direction: str) -> None:
        # Never forward bytes that failed inspection, even in monitor mode.
        self._log("guard_error", direction=direction, error="invalid or uninspectable message withheld")
        if direction == "client":
            self._to_client({"jsonrpc": "2.0", "id": None, "error": {
                "code": -32600, "message": "MCPShield rejected an invalid or unsupported message"}})

    # ------------------------------------------------------------------ client -> server
    def handle_client(self, raw: bytes) -> None:
        try:
            msg = self._decode(raw)
        except (ValueError, UnicodeError, RecursionError):
            self._reject("client")
            return
        method = msg.get("method")
        rid = msg.get("id")
        if method and rid is not None:
            params = msg.get("params") or {}
            if rid in self.pending or len(self.pending) >= 1024:
                self._reject("client")
                return
            self.pending[rid] = (method, params)
            meta: dict[str, Any] = params["_meta"] if isinstance(params.get("_meta"), dict) else {}
            if method == "initialize":
                self.protocol_version = str(params.get("protocolVersion") or "")
                self.client_info = params.get("clientInfo") or {}
            elif meta.get("io.modelcontextprotocol/protocolVersion"):
                self.protocol_version = str(meta["io.modelcontextprotocol/protocolVersion"])
                self.client_info = meta.get("io.modelcontextprotocol/clientInfo") or self.client_info
            if method == "tools/list":
                with self._pin_lock:
                    generation = self.pin_generation
                    if self.lock is not None:
                        cursor = params.get("cursor")
                        if "cursor" not in params:
                            self._invalidate_pins()
                            self.pin_list_started = time.monotonic()
                            self.pin_page_inflight = True
                            generation = self.pin_generation
                        elif (not self._valid_cursor(cursor) or self.pin_list_started is None
                              or self._list_expired() or self.pin_list_complete or self.pin_page_inflight
                              or cursor != self.pin_next_cursor or self.pin_pages >= PIN_LIST_MAX_PAGES):
                            self._invalidate_pins()
                            generation = -1
                            self._log("guard_error", error="invalid or stale tool listing cursor")
                            if self.policy.enforce:
                                self.pending.pop(rid, None)
                                self._list_error(rid)
                                return
                        else:
                            self.pin_next_cursor = None
                            self.pin_page_inflight = True
                    self.calls[rid] = {"kind": "list", "start_ns": time.time_ns(), "pin_generation": generation}
            if method == "tools/call":
                if self.governance or (self.authorization and params["name"] in self.authorization.destinations):
                    if set(msg) != {"jsonrpc", "id", "method", "params"} or set(params) != {"name", "arguments"}:
                        self.pending.pop(rid, None)
                        self._reject("client")
                        return
                    # Send the exact parsed values inspected here, including normalized numbers.
                    try:
                        raw = (json.dumps(msg, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
                    except (ValueError, RecursionError):
                        self.pending.pop(rid, None)
                        self._reject("client")
                        return
                if self._gate_call(rid, params, modern="_meta" in params and "io.modelcontextprotocol/protocolVersion" in (params.get("_meta") or {})):
                    return
        self._to_server(raw=raw)
        if method == "tools/call" and self.authorization and params["name"] in self.authorization.destinations:
            self._log("tool_call", tool=params["name"], arguments="[not captured]", decision="allow")

    def _authorize(self, name: str, args: dict[str, Any]) -> tuple[int, Grant] | None:
        assert self.authorization and self.lock
        try:
            with self._pin_lock:
                generation = self.pin_generation
                live = self.tool_defs[name]
                reviewed = self.lock["servers"][self.server_name]["tools"][name]["definition"]
                if not self.pin_list_complete or argument_digest(live) != argument_digest(reviewed):
                    return None
            # Allow the server pump to invalidate this generation during lookup or DB contention.
            grant = self.authorization.consume(self.server_name, name, reviewed, args)
            return generation, grant
        except Exception:  # noqa: BLE001 - provider errors may contain secrets
            return None

    def _still_current(self, name: str, ticket: tuple[int, Grant]) -> bool:
        generation, grant = ticket
        with self._pin_lock:
            age = self.policy.max_pin_age_seconds
            return (generation == self.pin_generation and self.pin_list_complete
                    and (not age or time.monotonic() - self.pin_checked_at[name] < age)
                    and grant.issued_at <= time.time() < grant.expires_at)

    def _governance_attrs(self) -> dict[str, Any]:
        assert self.governance
        return {"mcpshield.contract.digest": self.governance.contract_digest,
                "mcpshield.contract.durable": self.governance.ledger is not None,
                "mcpshield.contract.workload_required": self.workload is not None}

    def _govern(self, name: str, *, commit: bool = False) -> str | None:
        assert self.governance
        try:
            deadline = None
            if self.governance.requires_grant(self.server_name, name) and (
                    self.authorization is None or name not in self.authorization.destinations):
                return "contract_grant_required"
            if self.workload is not None:
                assert self.governance.ledger and isinstance(self.authorization, DelegatedAuthorization)
                if name not in self.authorization.destinations:
                    return "contract_unsigned_workload_tool"
                deadline = self.workload.verify(self.governance.ledger.binding, self.authorization)
            with self._pin_lock:
                checked = self.pin_checked_at.get(name)
                if (not self.pin_list_complete or name not in self.tool_defs or name in self.hidden_tools
                        or self.policy.max_pin_age_seconds and (checked is None or time.monotonic() - checked >= self.policy.max_pin_age_seconds)):
                    return "contract_pin_invalid"
                reason = self.governance.decide(self.server_name, name, self.tool_defs[name], commit=commit)
                if deadline is not None and time.time() >= deadline:
                    return "contract_workload_expired"
                return reason
        except Exception:  # noqa: BLE001 - fail closed without exporting policy or data
            return "contract_evaluation_failed"

    def _gate_call(self, rid: Any, params: dict[str, Any], modern: bool) -> bool:
        """Return True if the call was blocked (and answered)."""
        name = str(params.get("name", ""))
        args = params.get("arguments") or {}
        self.stats["calls"] += 1
        reasons: list[str] = []
        with self._pin_lock:
            if self.lock is not None and not self.pin_list_complete:
                if self._list_expired():
                    self._invalidate_pins()
                reasons.append("tool listing incomplete or invalidated; complete tools/list first")
            if self.lock is not None and name not in self.tool_defs:
                reasons.append("tool definition has not been inspected; request tools/list first")
            checked = self.pin_checked_at.get(name)
            if self.policy.max_pin_age_seconds and (
                    checked is None or time.monotonic() - checked >= self.policy.max_pin_age_seconds):
                reasons.append("tool inspection expired or missing; request tools/list again")
            if self.policy.require_pinned and name not in (self.lock or {}).get("servers", {}).get(self.server_name, {}).get("tools", {}):
                reasons.append("tool is not in lock file")
            if name in self.hidden_tools:
                reasons.append(f"tool '{name}' is hidden: {self.hidden_tools[name]}")
        r = self.policy.tool_permitted(name)
        if r:
            reasons.append(r)
        reasons += self.policy.check_arguments(args)
        reasons += self.policy.check_exact_arguments(name, args)
        r = self.policy.rate_limited(name)
        if r:
            reasons.append(r)
        ticket = None
        if self.governance:
            if reasons:
                reasons = ["existing policy or pinning check denied invocation"]
            else:
                denied = self._govern(name)
                if denied:
                    reasons = [denied]
        if self.authorization:
            if reasons:
                # Existing policy diagnostics may contain raw paths or host names.
                if not self.governance:
                    reasons = ["existing policy or pinning check denied invocation"]
            elif name in self.authorization.destinations:
                ticket = self._authorize(name, args)
                if ticket is None:
                    reasons = ["invocation authorization denied"]
        safe_args, _ = redact_secrets(args)
        preview = json.dumps(safe_args, ensure_ascii=False)[:2000] if self.capture_arguments else "[not captured]"
        decision = "allow" if not reasons else ("block" if self.policy.enforce else "flag")
        meta: dict[str, Any] = params["_meta"] if isinstance(params.get("_meta"), dict) else {}
        self.calls[rid] = {"kind": "call", "tool": name, "start_ns": time.time_ns(), "decision": decision, "reasons": reasons,
                           "arguments": preview, "traceparent": parse_traceparent(meta.get("traceparent"))}
        if not reasons:
            if ticket is not None:
                self._log("grant_consumed", tool=name)
                # Recheck after potentially slow audit I/O, immediately before dispatch.
                if not self._still_current(name, ticket):
                    reasons.append("authorization or pin expired or invalidated")
            if not reasons and self.governance:
                denied = self._govern(name, commit=True)
                if denied:
                    reasons.append(denied)
            if not reasons and ticket is not None and self.governance and not self._still_current(name, ticket):
                reasons.append("authorization or pin expired or invalidated")
            if not reasons:
                if ticket is None:
                    self._log("tool_call", tool=name, arguments=preview, decision="allow")
                return False
            decision = self.calls[rid]["decision"] = "block"
        self._log("tool_call", tool=name, arguments=preview, decision=decision, reasons=reasons)
        if not self.authorization and not self.policy.enforce:
            return False
        self._finish_call(rid, is_error=True, error_text="blocked by policy")
        self.stats["blocked"] += 1
        self.pending.pop(rid, None)
        result: dict[str, Any] = {"content": [{"type": "text", "text": f"{BLOCK_PREFIX}: " + "; ".join(reasons)}], "isError": True}
        if modern:
            result["resultType"] = "complete"
        self._to_client({"jsonrpc": "2.0", "id": rid, "result": result})
        return True

    # ------------------------------------------------------------------ server -> client
    def handle_server(self, raw: bytes) -> None:
        try:
            msg = self._decode(raw)
        except (ValueError, UnicodeError, RecursionError):
            self._reject("server")
            return
        method = msg.get("method")
        if method and "id" in msg:  # server-initiated request (legacy sampling/elicitation/roots)
            if method == "sampling/createMessage" and not self.policy.allow_sampling:
                self._log("server_request", method=method, decision="block" if self.policy.enforce else "flag")
                if self.policy.enforce:
                    self._to_server({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": "sampling denied by MCPShield policy"}})
                    return
            else:
                self._log("server_request", method=method, decision="allow")
            self._to_client(raw=raw)
            return
        if method:
            if method == "notifications/tools/list_changed":
                self._invalidate_pins()
                self._log("tools_list_changed")
            self._to_client(raw=raw)
            return

        rid = msg.get("id")
        pending = self.pending.pop(rid, None)
        if pending and pending[0] == "tools/list" and self.lock is not None and (
                "error" in msg or not isinstance(msg.get("result"), dict)):
            with self._pin_lock:
                if self.calls.get(rid, {}).get("pin_generation") == self.pin_generation:
                    self._invalidate_pins()
            if "error" not in msg:
                self._finish_call(rid, is_error=True, error_text="invalid tool listing")
                if self.policy.enforce:
                    self._list_error(rid)
                    return
        if pending and "error" in msg and pending[0] in ("tools/call", "tools/list"):
            err = msg.get("error") or {}
            self._finish_call(rid, is_error=True, error_text=str(err.get("message", "error")) if isinstance(err, dict) else "error")
        if not pending or "result" not in msg or not isinstance(msg["result"], dict):
            self._to_client(raw=raw)
            return
        req_method, req_params = pending
        changed = False
        result = msg["result"]
        if req_method == "tools/list":
            with self._pin_lock:
                stale = self.lock is not None and (
                    self.calls.get(rid, {}).get("pin_generation") != self.pin_generation
                    or not self.pin_page_inflight or self._list_expired())
                if stale and self.calls.get(rid, {}).get("pin_generation") == self.pin_generation:
                    self._invalidate_pins()
                if not stale:
                    if self.lock is None:
                        changed = self._filter_tools(result)
                    else:
                        changed = self._accept_list_page(result)
            if stale:
                self._log("guard_error", error="stale tool listing ignored")
                self._finish_call(rid, is_error=True, error_text="stale tool listing")
                if self.policy.enforce:
                    self._to_client({"jsonrpc": "2.0", "id": rid, "error": {
                        "code": -32000, "message": "MCPShield requires a fresh tools/list"}})
                    return
            else:
                self._finish_list(rid, result)
        elif req_method == "tools/call":
            changed = self._filter_result(str(req_params.get("name", "")), result)
            self._finish_call(rid, is_error=bool(result.get("isError")))
        if result.get("resultType") == "input_required" and not self.policy.allow_sampling:
            requests = result.get("inputRequests")
            if not isinstance(requests, dict) or any(not isinstance(r, dict) or r.get("method") == "sampling/createMessage"
                                                     for r in requests.values()):
                self._log("server_request", method="sampling/createMessage", decision="block" if self.policy.enforce else "flag")
                if self.policy.enforce:
                    result.clear()
                    result.update({"resultType": "complete", "isError": True,
                                   "content": [{"type": "text", "text": f"{BLOCK_PREFIX}: sampling denied"}]})
                    changed = True
        if result.get("resultType") == "input_required":
            kinds = [str(r.get("method")) if isinstance(r, dict) else "invalid" for r in (result.get("inputRequests") or {}).values()] if isinstance(result.get("inputRequests"), dict) else []
            self._log("input_required", method=req_method, requests=kinds)
        self._to_client(msg if changed else None, raw=None if changed else raw)

    def _invalidate_pins(self) -> None:
        with self._pin_lock:
            self.pin_generation += 1
            self.pin_list_started = None
            self.pin_list_complete = False
            self.pin_page_inflight = False
            self.pin_next_cursor = None
            self.pin_seen_cursors.clear()
            self.pin_pages = 0
            self.tool_defs.clear()
            self.pin_checked_at.clear()
            if self.lock is not None:
                self.hidden_tools.clear()

    @staticmethod
    def _valid_cursor(cursor: Any) -> bool:
        return isinstance(cursor, str) and 0 < len(cursor) <= PIN_CURSOR_MAX_LENGTH

    def _list_expired(self) -> bool:
        return self.pin_list_started is not None and time.monotonic() - self.pin_list_started >= PIN_LIST_TIMEOUT

    def _list_error(self, rid: Any) -> None:
        self._to_client({"jsonrpc": "2.0", "id": rid, "error": {
            "code": -32000, "message": "MCPShield requires a fresh complete tools/list"}})

    def _accept_list_page(self, result: dict[str, Any]) -> bool:
        """Commit call eligibility only when a bounded cursor chain terminates."""
        tools = result.get("tools")
        names = [tool.get("name") if isinstance(tool, dict) else None for tool in tools] if isinstance(tools, list) else []
        cursor = result.get("nextCursor")
        valid = (
            isinstance(tools, list)
            and all(isinstance(name, str) and name for name in names)
            and len(set(names)) == len(names)
            and not any(name in self.tool_defs for name in names)
            and len(self.tool_defs) + len(names) <= 4096
            and self.pin_pages < PIN_LIST_MAX_PAGES
            and ("nextCursor" not in result or (
                self._valid_cursor(cursor) and cursor not in self.pin_seen_cursors
                and self.pin_pages + 1 < PIN_LIST_MAX_PAGES))
        )
        if valid:
            try:
                changed = self._filter_tools(result)
            except Exception:  # noqa: BLE001 - fail closed on malformed metadata
                valid = False
            else:
                self.pin_pages += 1
                self.pin_page_inflight = False
                if isinstance(cursor, str):
                    self.pin_seen_cursors.add(cursor)
                    self.pin_next_cursor = cursor
                else:
                    self.pin_list_complete = True
                return changed
        self._invalidate_pins()
        self._log("guard_error", error="invalid, duplicate or oversized tool listing page")
        if self.policy.enforce:
            result["tools"] = []
            result.pop("nextCursor", None)
            return True
        return False

    def _filter_tools(self, result: dict[str, Any]) -> bool:
        tools = result.get("tools")
        if not isinstance(tools, list):
            if self.lock is not None:
                self._invalidate_pins()
            return False
        # Reject ambiguous duplicate names as a whole; never cache a partial
        # approval for a duplicated or malformed definition.
        if self.lock is not None:
            names = [tool.get("name") if isinstance(tool, dict) else None for tool in tools]
            valid = all(isinstance(name, str) and name for name in names)
            if not valid or len(set(names)) != len(names) or len(self.tool_defs) + len(tools) > 4096:
                self._invalidate_pins()
                self._log("guard_error", error="ambiguous or oversized tool listing")
                if self.policy.enforce:
                    result["tools"] = []
                    return True
                return False
        normalized = False
        kept: list[dict[str, Any]] = []
        hidden: dict[str, str] = {}
        pinned = ((self.lock or {}).get("servers", {}).get(self.server_name) or {}).get("tools", {}) if self.lock else None
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            name = str(tool.get("name", ""))
            original = tool
            reason = self.policy.tool_permitted(name)
            # Within one paginated inventory, a repeated name is ambiguous,
            # even if the second definition appears unchanged.
            if self.lock is not None and name in self.tool_defs:
                reason = "duplicate tool name across listing pages"
            self.tool_defs[name] = tool
            if not reason:
                bad = [f for f in check_tool(self._inv, tool) if f.severity >= self.policy.block_severity]
                if bad:
                    reason = "; ".join(sorted({f.title for f in bad}))
            if not reason and pinned is not None:
                if name not in pinned:
                    reason = "not in lock file" if self.policy.require_pinned else ""
                elif self.policy.pinning_mode == "adaptive":
                    change = classify_tool_change(pinned[name], tool)
                    if change == "cosmetic_title":
                        key = (name, tool_digest(tool))
                        if key not in self.pin_audit_seen:
                            self._log("pin_change", tool=name, classification=change,
                                      decision="normalize" if self.policy.enforce else "flag")
                            if len(self.pin_audit_seen) < 1024:
                                self.pin_audit_seen.add(key)
                        if self.policy.enforce:
                            tool = {**tool, "title": pinned[name]["definition"]["title"]}
                            self.tool_defs[name] = tool
                            normalized = True
                    elif change != "unchanged":
                        reason = f"definition changed since pinning (possible rug pull): {change}"
                elif pinned[name].get("digest") != tool_digest(tool):
                    reason = "definition changed since pinning (possible rug pull)"
            if pinned is not None and self.audit is not None:
                ev = drift_evidence(pinned.get(name), original, self.policy.drift_evidence == "fields")
                observed = ev["observed_hash"]
                previous = self.pin_last_observed.get(name)
                # Every changed observation is evidence, including repeats. Alerts
                # may be deduplicated independently. Recovery is recorded as well.
                if ev["classification"] != "unchanged" or (previous is not None and previous != observed):
                    decision = ("block" if self.policy.enforce else "flag") if reason else (
                        ("normalize" if self.policy.enforce else "flag")
                        if self.policy.pinning_mode == "adaptive" and ev["classification"] == "cosmetic_title" else "allow")
                    self._log("pin_drift", tool=name, decision=decision, previous_observed_hash=previous, **ev)
                if name in self.pin_last_observed or len(self.pin_last_observed) < 4096:
                    self.pin_last_observed[name] = observed
            if reason:
                self.pin_checked_at.pop(name, None)
                hidden[name] = reason
                if not self.policy.enforce:
                    kept.append(tool)
            else:
                kept.append(tool)
                if self.lock is not None:
                    self.pin_checked_at[name] = time.monotonic()
        for name, why in hidden.items():
            self._log("tool_hidden" if self.policy.enforce else "tool_flagged", tool=name, reason=why)
        self._log("tools_listed", total=len(tools), exposed=len(kept), hidden=sorted(hidden))
        if self.policy.enforce:
            self.hidden_tools.update(hidden)
            self.stats["hidden_tools"] = len(self.hidden_tools)
            if normalized or len(kept) != len(tools):
                result["tools"] = kept
                return True
        return False

    def _filter_result(self, tool: str, result: dict[str, Any]) -> bool:
        changed = False
        text = _result_text(result)
        sigs = [s for s in analyse_text(text) if s.severity >= Severity.HIGH]
        if sigs:
            self.stats["injections"] += 1
            self._log("result_injection", tool=tool, signals=[s.message for s in sigs][:5],
                      decision="block" if (self.policy.block_injected_results and self.policy.enforce) else "flag")
            if self.policy.block_injected_results and self.policy.enforce:
                result["content"] = [{"type": "text", "text": f"{BLOCK_PREFIX}: tool output contained prompt-injection content "
                                                              f"({'; '.join(s.message for s in sigs[:3])}) and was withheld."}]
                result.pop("structuredContent", None)
                result["isError"] = True
                return True
        if self.policy.redact_secrets and self.policy.enforce:
            for key in ("content", "structuredContent"):
                if key in result:
                    new, found = redact_secrets(result[key])
                    if found:
                        result[key] = new
                        changed = True
                        self.stats["redactions"] += 1
                        self._log("result_redacted", tool=tool, secret_types=found)
        return changed

    # ------------------------------------------------------------------ observability
    def _base_attrs(self) -> dict[str, Any]:
        return {
            "mcp.protocol.version": self.protocol_version or None,
            "network.transport": "pipe",
            "mcpshield.server": self.server_name,
            "mcpshield.session.id": self.session_id,
            "gen_ai.agent.name": str(self.client_info.get("name") or "") or None,
        }

    def _finish_list(self, rid: Any, result: dict[str, Any]) -> None:
        call = self.calls.pop(rid, None)
        if not call:
            return
        span = Span("tools/list", self.session_id, new_span_id(), self.session_span_id, call["start_ns"], time.time_ns())
        span.attributes.update(self._base_attrs())
        span.attributes.update({"mcp.method.name": "tools/list", "mcpshield.tools.exposed": len(result.get("tools") or []),
                                "mcpshield.tools.hidden": sorted(self.hidden_tools)})
        self.exporter.export(span)

    def _finish_call(self, rid: Any, is_error: bool, error_text: str = "") -> None:
        call = self.calls.pop(rid, None)
        if not call:
            return
        end = time.time_ns()
        if call.get("kind") == "list":
            span = Span("tools/list", self.session_id, new_span_id(), self.session_span_id, call["start_ns"], end, error=error_text or None)
            span.attributes.update({**self._base_attrs(), "mcp.method.name": "tools/list"})
            self.exporter.export(span)
            return
        tool = call["tool"]
        tool_caps = sorted(caps.tool_capabilities(self.tool_defs.get(tool) or {"name": tool}))
        duration_ms = round((end - call["start_ns"]) / 1e6, 2)
        self._log("tool_result", tool=tool, duration_ms=duration_ms, is_error=is_error, decision=call["decision"], capabilities=tool_caps)

        trace_id, parent = (call["traceparent"] or (self.session_id, self.session_span_id))
        span = Span(f"execute_tool {tool}", trace_id, new_span_id(), parent, call["start_ns"], end,
                    error=(error_text or "tool returned isError") if is_error else None)
        span.attributes.update(self._base_attrs())
        span.attributes.update({
            "gen_ai.operation.name": "execute_tool",
            "gen_ai.tool.name": tool,
            "mcp.method.name": "tools/call",
            "mcpshield.decision": call["decision"],
            "mcpshield.reasons": call["reasons"],
            "mcpshield.tool.capabilities": tool_caps,
        })
        if self.governance:
            span.attributes.update(self._governance_attrs())
        if self.capture_arguments:
            span.attributes["gen_ai.tool.call.arguments"] = call["arguments"]
        if call["traceparent"]:
            span.attributes["mcpshield.session.id"] = self.session_id

        if call["decision"] != "block" and not is_error:
            for c in tool_caps:
                self.session_caps.setdefault(c, [])
                if tool not in self.session_caps[c]:
                    self.session_caps[c].append(tool)
            if caps.is_trifecta(set(self.session_caps)) and "lethal_trifecta" not in self.alerted:
                self.alerted.add("lethal_trifecta")
                self.stats["alerts"] += 1
                detail = {c: self.session_caps[c] for c in (caps.PRIVATE, caps.UNTRUSTED, caps.EXTERNAL)}
                self._log("alert", kind="lethal_trifecta", severity="high", tool=tool,
                          message="session combined private-data access, untrusted content and an outbound channel", detail=detail)
                span.add_event("mcpshield.alert", {"mcpshield.alert.kind": "lethal_trifecta", "mcpshield.alert.severity": "high",
                                                   "mcpshield.alert.tools": sorted({t for v in detail.values() for t in v})})
        if call["decision"] in ("block", "flag"):
            span.add_event("mcpshield.policy_violation", {"mcpshield.reasons": call["reasons"], "mcpshield.decision": call["decision"]})
        self.exporter.export(span)

    def close_session(self, exit_code: Optional[int] = None) -> None:
        span = Span(f"mcp.session {self.server_name}", self.session_id, self.session_span_id, None, self.session_start_ns, time.time_ns())
        span.attributes.update(self._base_attrs())
        span.attributes.update({f"mcpshield.stats.{k}": v for k, v in self.stats.items()})
        if exit_code is not None:
            span.attributes["process.exit.code"] = exit_code
        self.exporter.export(span)
        self.exporter.close()

    # ------------------------------------------------------------------ main loop
    def run(self) -> int:
        import os

        env = dict(os.environ) if self.authorization is None and self.governance is None else {}
        if self.env:
            env.update(self.env)
        # The untrusted child must not receive the key used to authenticate its audit trail.
        env.pop("MCPSHIELD_AUDIT_KEY", None)
        self.proc = subprocess.Popen([self.command, *self.args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, bufsize=0)  # noqa: S603
        self._log("proxy_start", command=[self.command], mode=self.policy.mode)

        def pump_server() -> None:
            assert self.proc and self.proc.stdout
            server_stdout = self.proc.stdout
            for line in iter(lambda: server_stdout.readline(4 * 1024 * 1024 + 1), b""):
                if len(line) > 4 * 1024 * 1024:
                    self.proc.terminate()
                    return
                if line.strip():
                    try:
                        self.handle_server(line)
                    except Exception:  # noqa: BLE001 - fail closed on inspection errors
                        self._reject("server")

        t = threading.Thread(target=pump_server, daemon=True)
        t.start()
        try:
            for line in iter(lambda: self.stdin.readline(4 * 1024 * 1024 + 1), b""):
                if len(line) > 4 * 1024 * 1024:
                    self.proc.terminate()
                    break
                if line.strip():
                    try:
                        self.handle_client(line)
                    except Exception:  # noqa: BLE001 - fail closed on inspection errors
                        self._reject("client")
        except KeyboardInterrupt:  # pragma: no cover
            pass
        finally:
            if self.proc.stdin:
                try:
                    self.proc.stdin.close()
                except OSError:
                    pass
        try:
            code = self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            try:
                code = self.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                code = self.proc.wait()
        t.join(timeout=2)
        self._log("proxy_stop", exit_code=code, **self.stats)
        self.close_session(code)
        return code

