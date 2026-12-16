# SPDX-License-Identifier: Apache-2.0
"""Run from checkout with python tests/benchmark_authorization.py."""

import platform
from dataclasses import replace as replace_auth
import sqlite3
import statistics
import tempfile
from pathlib import Path
from time import perf_counter_ns

import cryptography
from authorization_lab import APPROVED, Ed25519PrivateKey, fixture, guard, line, sign_fixture

from mcpshield.proxy.authorization import provision_ledger
from mcpshield.proxy.policy import Policy


def run(path):
    provision_ledger(path)
    key = Ed25519PrivateKey.generate()
    grants = iter([sign_fixture(key) for _ in range(550)])
    auth = replace_auth(fixture(path)[0], public_key=key.public_key().public_bytes_raw(), lookup=lambda _: next(grants))
    guards = [guard(config, policy=Policy(require_pinned=True, rate_default_per_minute=0)) for config in (None, auth)]
    samples = [[], []]
    for i in range(550):
        request = line(id=i + 2, method="tools/call", params={"name": "send_report", "arguments": APPROVED})
        for j in (i % 2, 1 - i % 2):
            g = guards[j]
            before = g.proc.stdin.tell()
            start = perf_counter_ns()
            g.handle_client(request)
            elapsed = (perf_counter_ns() - start) / 1000
            if g.proc.stdin.tell() <= before:
                raise RuntimeError("benchmark invocation denied")
            g.handle_server(line(id=i + 2, result={"content": []}))
            if i >= 50:
                samples[j].append(elapsed)
    print(platform.system(), platform.machine(), platform.python_version(), cryptography.__version__, sqlite3.sqlite_version)
    for label, times in zip(("strict", "grant"), samples, strict=True):
        print(label, len(times), "median us", round(statistics.median(times), 2), "p95 us", round(sorted(times)[474], 2))
    print("paired median delta us", round(statistics.median(b - a for a, b in zip(*samples, strict=True)), 2))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp) / "spent.db")
