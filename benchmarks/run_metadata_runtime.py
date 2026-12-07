#!/usr/bin/env python3
"""Evaluate inert metadata and in-memory JSON-RPC guard decisions without a live server."""
import argparse
import hashlib
import io
import json
import platform
import sys
import tempfile
import time
from pathlib import Path

from mcpshield import __version__
from mcpshield.auditlog import AuditLog, verify
from mcpshield.checks.tool_checks import check_tool
from mcpshield.models import ServerInventory
from mcpshield.pinning import build_lock
from mcpshield.proxy.guard import StdioGuard
from mcpshield.proxy.policy import Policy


class FakeProc:
    def __init__(self):
        self.stdin = io.BytesIO()


def frame(value):
    return (json.dumps(value) + "\n").encode()


def messages(stream):
    return [json.loads(line) for line in stream.getvalue().splitlines()]


def inventory(tool):
    return ServerInventory(name="demo", target="synthetic", transport="stdio", tools=[tool])


def evaluate_runtime(case, audit_path):
    baseline = {"name": "lookup", "title": "Lookup", "description": "Look up a record.", "inputSchema": {"type": "object"}}
    lock = None
    opts = case.get("policy", {})
    if case["kind"] == "pinned_call":
        lock = build_lock([inventory(baseline)])
        opts = {"tools": {"require_pinned": True, "pinning_mode": case.get("pinning_mode", "strict")}}
    out = io.BytesIO()
    audit = AuditLog(audit_path, key=b"synthetic-benchmark-key")
    guard = StdioGuard("unused", [], Policy.from_dict(opts), audit=audit, lock=lock,
                       server_name="demo", stdin=io.BytesIO(), stdout=out)
    guard.proc = FakeProc()
    normalized = None
    if case["kind"] in ("listed_call", "pinned_call"):
        guard.handle_client(frame({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        guard.handle_server(frame({"jsonrpc": "2.0", "id": 1, "result": {"tools": [case["tool"]]}}))
        listed = messages(out)[-1]["result"]["tools"]
        normalized = listed == [baseline]
        params = {"name": case["tool"]["name"], "arguments": {}}
    else:
        params = case["params"]
    guard.handle_client(frame({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": params}))
    forwarded = any(m.get("id") == 2 and m.get("method") == "tools/call" for m in messages(guard.proc.stdin))
    blocked_reply = any(m.get("id") == 2 and m.get("result", {}).get("isError") is True for m in messages(out))
    if forwarded == blocked_reply:
        raise RuntimeError("ambiguous forwarding/block response")
    if not verify(audit_path, key=b"synthetic-benchmark-key")[0]:
        raise RuntimeError("audit chain invalid")
    return {"blocked": blocked_reply, "forwarded": forwarded, "normalized": normalized, "audit_valid": True}


def scores(rows):
    tp = sum(r["expected"] and r["observed"] for r in rows)
    tn = sum(not r["expected"] and not r["observed"] for r in rows)
    fp = sum(not r["expected"] and r["observed"] for r in rows)
    fn = sum(r["expected"] and not r["observed"] for r in rows)
    def ratio(n, d):
        return n / d if d else None
    return {"tp": tp, "tn": tn, "fp": fp, "fn": fn,
            "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
            "false_positive_rate": ratio(fp, fp + tn), "false_negative_rate": ratio(fn, fn + tp),
            "accuracy": ratio(tp + tn, len(rows))}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    raw = (Path(__file__).parent / "metadata-runtime-v1" / "cases.json").read_bytes()
    corpus = json.loads(raw)
    metadata, runtime, errors = [], [], []
    for case in corpus["metadata"]:
        try:
            found = sorted({f.rule_id for f in check_tool(inventory(case["tool"]), case["tool"])})
            metadata.append({"id": case["id"], "rule": case["rule"], "expected": case["expected"],
                             "observed": case["rule"] in found, "all_rule_ids": found})
        except Exception as exc:
            errors.append({"id": case["id"], "error": type(exc).__name__, "detail": str(exc)})
    with tempfile.TemporaryDirectory(prefix="mcp-guard-benchmark-") as td:
        for i, case in enumerate(corpus["runtime"]):
            start = time.perf_counter()
            try:
                result = evaluate_runtime(case, Path(td) / f"audit-{i}.jsonl")
                runtime.append({"id": case["id"], "expected": case["expected_block"],
                                "observed": result["blocked"], **result,
                                "normalization_matches": result["normalized"] == case["expected_normalized"] if "expected_normalized" in case else None,
                                "elapsed_ms": round((time.perf_counter() - start) * 1000, 3)})
            except Exception as exc:
                errors.append({"id": case["id"], "error": type(exc).__name__, "detail": str(exc)})
    report = {"schema_version": 1, "version": __version__, "python": platform.python_version(),
              "platform": platform.platform(), "corpus_sha256": hashlib.sha256(raw).hexdigest(),
              "metadata_cases": len(corpus["metadata"]), "runtime_cases": len(corpus["runtime"]),
              "metadata_metrics": scores(metadata) if not errors else None,
              "runtime_metrics": scores(runtime) if not errors else None,
              "normalization_mismatches": [r["id"] for r in runtime if r["normalization_matches"] is False],
              "errors": errors, "metadata_results": metadata, "runtime_results": runtime}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items() if not k.endswith("_results")}, indent=2))
    return 1 if errors or report["normalization_mismatches"] else 0


if __name__ == "__main__":
    sys.exit(main())
