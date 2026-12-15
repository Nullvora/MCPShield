# SPDX-License-Identifier: Apache-2.0
"""Time the guard including fresh TLS, PostgreSQL spend and memory forwarding."""

import json
import statistics
from concurrent.futures import ThreadPoolExecutor
from importlib.metadata import version
from time import perf_counter_ns

from authorization_lab import APPROVED, fixture, guard
from distributed_lab import cluster
from quick_check import attempt


def measure(ledger, workers):
    def protected(g):
        start = perf_counter_ns()
        if not attempt(g, 2, "send_report", APPROVED):
            raise RuntimeError("unexpected denial")
        return (perf_counter_ns() - start) / 1e6

    guards = [guard(fixture(ledger)[0]) for _ in range(110)]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(protected, guards[:10]))
        start = perf_counter_ns()
        times = list(pool.map(protected, guards[10:]))
        elapsed = (perf_counter_ns() - start) / 1e9
    return {
        "workers": workers,
        "samples": len(times),
        "warmups": 10,
        "median_ms": round(statistics.median(times), 3),
        "p95_ms": round(sorted(times)[94], 3),
        "calls_per_second": round(len(times) / elapsed, 2),
        "raw_ms": [round(v, 4) for v in times],
    }


if __name__ == "__main__":
    with cluster() as pg:
        print(
            json.dumps({"postgres": pg.version, "psycopg": version("psycopg"), "runs": [measure(pg.ledger, n) for n in (1, 4)]}, indent=2)
        )
