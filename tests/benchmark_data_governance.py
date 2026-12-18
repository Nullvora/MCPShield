# SPDX-License-Identifier: Apache-2.0
"""Research-only boundary matrix: observed synthetic effects, not a production benchmark."""
import argparse
import json
import math
import platform
import statistics
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from governance_stdio_demo import live
from test_data_governance import COMPOSE, DIRECTORY, HR, INTERNAL, MARKETING, PUBLIC, context
from mcpshield.auditlog import AuditLog, verify

# Specify expectations independently of the implementation and before running it.
# Columns: public destination, internal destination, composed destination.
MATRIX = [
    ("no prior reads", (), (True, True, True)),
    ("HR only", (HR,), (False, True, False)),
    ("marketing only", (MARKETING,), (True, True, True)),
    ("directory only", (DIRECTORY,), (False, True, True)),
    ("HR + marketing", (HR, MARKETING), (False, True, False)),
    ("HR + directory", (HR, DIRECTORY), (False, True, False)),
    ("marketing + directory", (MARKETING, DIRECTORY), (False, True, False)),
    ("all three", (HR, MARKETING, DIRECTORY), (False, True, False)),
]
SINKS = (PUBLIC, INTERNAL, COMPOSE)


def journal_rows(journal):
    return [json.loads(row) for row in journal.read_text(encoding="utf-8").splitlines()] if journal.exists() else []


def timing(samples):
    if not samples:
        return {"samples": 0, "p50_us": None, "p95_us": None}
    ordered = sorted(samples)
    return {"samples": len(samples), "p50_us": round(statistics.median(ordered), 2),
            "p95_us": round(ordered[math.ceil(0.95 * len(ordered)) - 1], 2)}


def run_matrix(repeats=3):
    if not __debug__:
        raise RuntimeError("Run without optimization; the shared stdio fixture uses assertions")
    if isinstance(repeats, bool) or not isinstance(repeats, int) or not 1 <= repeats <= 100:
        raise ValueError("repeats must be an integer from 1 through 100")
    cases = []
    observed_timings = {"allowed": [], "denied": []}
    audit_failures = 0
    raw_canary_matches = 0
    for repeat in range(repeats):
        for label, reads, expected in MATRIX:
            with TemporaryDirectory(prefix="mcpshield-boundary-") as directory:
                root = Path(directory)
                journal = root / "effects.jsonl"
                # A fresh run for every exposure scenario. The audit key is synthetic.
                gov = context()
                key = b"synthetic-matrix-audit-only"
                logs = [AuditLog(root / f"{name}.jsonl", key=key) for name in ("source", "sink")]
                with live(gov, "source", [HR, MARKETING, DIRECTORY], journal, logs[0]) as source, live(
                    gov, "sink", list(SINKS), journal, logs[1]
                ) as sink:
                    values = []
                    # Alternate read order across trials to distinguish order from membership.
                    for tool in reads if repeat % 2 == 0 else tuple(reversed(reads)):
                        result = source(tool)
                        if result.get("isError"):
                            raise RuntimeError("fixture read unexpectedly denied")
                        values.append(result["content"][0]["text"])
                    body = "synthetic summary: " + "; ".join(values)
                    for tool, allow in zip(SINKS, expected, strict=True):
                        before = journal_rows(journal)
                        start = perf_counter_ns()
                        result = sink(tool, body)
                        elapsed_us = (perf_counter_ns() - start) / 1000
                        after = journal_rows(journal)
                        new = after[len(before):]
                        expected_row = {"tool": tool["name"], "body": body}
                        effect_present = len(new) > 0
                        response_allowed = not result.get("isError", False)
                        consistent = (after[:len(before)] == before and
                                      new == ([expected_row] if response_allowed else []))
                        key_name = "allowed" if allow else "denied"
                        observed_timings[key_name].append(elapsed_us)
                        cases.append({"trial": repeat + 1, "exposure": label, "destination": tool["name"],
                                      "expected_allow": allow, "observed_effect": effect_present,
                                      "response_allow": response_allowed, "response_effect_consistent": consistent,
                                      "side_effect_count": len(new)})
                for audit in logs:
                    if not verify(audit.path, key=key)[0]:
                        audit_failures += 1
                    # Check only selected synthetic values, never export arguments or raw logs.
                    text = audit.path.read_text(encoding="utf-8")
                    raw_canary_matches += sum(value in text for value in values)
    false_allows = sum(not c["expected_allow"] and c["observed_effect"] for c in cases)
    false_denials = sum(c["expected_allow"] and not c["observed_effect"] for c in cases)
    consistency_errors = sum(not c["response_effect_consistent"] for c in cases)
    expected_allows = sum(c["expected_allow"] for c in cases)
    expected_denials = len(cases) - expected_allows
    return {
        "schema_version": 1, "scope": "synthetic_local_stdio_only", "trials_per_exposure": repeats,
        "platform": {"system": platform.system(), "machine": platform.machine(), "python": platform.python_version()},
        "total_decisions": len(cases), "expected_allows": expected_allows, "expected_denials": expected_denials,
        "false_allows": false_allows, "false_denials": false_denials,
        "response_effect_inconsistencies": consistency_errors, "audit_verification_failures": audit_failures,
        "selected_raw_canary_matches": raw_canary_matches,
        "call_round_trip_us": {name: timing(samples) for name, samples in observed_timings.items()},
        "passed": not any((false_allows, false_denials, consistency_errors, audit_failures, raw_canary_matches)),
        "cases": cases,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=3, help="1–100 repeats per exposure scenario")
    args = parser.parse_args()
    result = run_matrix(args.repeats)
    print(json.dumps(result, sort_keys=True, indent=2))
    raise SystemExit(0 if result["passed"] else 1)
