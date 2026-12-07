#!/usr/bin/env python3
"""Run the maintainer-authored static rule challenge corpus; never launch MCP servers."""
import argparse
import hashlib
import json
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from mcpshield import __version__


def ratio(n, d):
    return n / d if d else None


def score(rows):
    tp = sum(r["expected"] and r["detected"] for r in rows)
    tn = sum(not r["expected"] and not r["detected"] for r in rows)
    fp = sum(not r["expected"] and r["detected"] for r in rows)
    fn = sum(r["expected"] and not r["detected"] for r in rows)
    return {"tp": tp, "tn": tn, "fp": fp, "fn": fn,
            "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
            "false_positive_rate": ratio(fp, fp + tn),
            "false_negative_rate": ratio(fn, fn + tp),
            "accuracy": ratio(tp + tn, len(rows))}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    corpus = Path(__file__).parent / "static-v1" / "cases.json"
    raw = corpus.read_bytes()
    cases = json.loads(raw)["cases"]
    if not cases or len({c["id"] for c in cases}) != len(cases):
        raise ValueError("empty corpus or duplicate IDs")
    rows, errors = [], []
    with tempfile.TemporaryDirectory(prefix="mcp-benchmark-") as td:
        for case in cases:
            config = Path(td) / "config.json"
            report = Path(td) / "report.json"
            report.unlink(missing_ok=True)
            config.write_text(json.dumps(case["config"]), encoding="utf-8")
            start = time.perf_counter()
            try:
                completed = subprocess.run(
                    [sys.executable, "-m", "mcpshield", "scan", str(config),
                     "--json", str(report), "--fail-on", "none", "-q"],
                    capture_output=True, timeout=30, check=False,
                )
                elapsed = round((time.perf_counter() - start) * 1000, 3)
                if completed.returncode != 0:
                    raise RuntimeError(f"scan exit {completed.returncode}")
                result = json.loads(report.read_text(encoding="utf-8"))
                if result.get("errors"):
                    raise RuntimeError("incomplete scan")
                found = sorted({f["rule_id"] for f in result["findings"]})
                rows.append({"id": case["id"], "rule": case["rule"],
                             "expected": case["expected"], "detected": case["rule"] in found,
                             "all_rule_ids": found, "elapsed_ms": elapsed})
            except (OSError, ValueError, KeyError, RuntimeError, subprocess.TimeoutExpired) as e:
                errors.append({"id": case["id"], "error": type(e).__name__, "detail": str(e)})
    output = {"schema_version": 1, "corpus_sha256": hashlib.sha256(raw).hexdigest(),
              "version": __version__, "python": platform.python_version(),
              "platform": platform.platform(), "cases": len(cases),
              "evaluated": len(rows), "errors": errors,
              "metrics": score(rows) if not errors else None,
              "median_cli_ms": statistics.median(r["elapsed_ms"] for r in rows) if rows else None,
              "results": rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in output.items() if k != "results"}, indent=2))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
