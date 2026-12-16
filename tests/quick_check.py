# SPDX-License-Identifier: Apache-2.0
"""Offline challenge using the actual guard with a synthetic issuer and memory pipes."""

import argparse
import json
import platform
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from importlib.metadata import version
from pathlib import Path
from threading import Barrier

from authorization_lab import APPROVED, fixture, guard, line

from mcpshield.proxy.authorization import provision_ledger


def attempt(g, rid, name="send_report", args=APPROVED):
    offset = g.proc.stdin.tell()
    reply_offset = g.stdout.tell()
    request = line(id=rid, method="tools/call", params={"name": name, "arguments": args})
    g.handle_client(request)
    sent = g.proc.stdin.getvalue()[offset:]
    if sent:
        if json.loads(sent) != json.loads(request):
            raise RuntimeError("forwarded message changed")
        return True
    reply = json.loads(g.stdout.getvalue()[reply_offset:])
    if reply.get("id") != rid or reply.get("result", {}).get("isError") is not True:
        raise RuntimeError("expected an explicit denial")
    return False


def run(root):
    ledger = root / "spent.sqlite"
    provision_ledger(ledger)
    auth, _ = fixture(ledger)
    g = guard(auth)
    results = {}
    results["read"] = attempt(g, 2, "read_note", {})
    g.handle_server(line(id=2, result={"content": [{"type": "text", "text": "other@example.invalid"}]}))
    recipient = json.loads(g.stdout.getvalue().splitlines()[-1])["result"]["content"][0]["text"]
    if recipient != "other@example.invalid":
        raise RuntimeError("synthetic read failed")
    results["changed_recipient"] = attempt(g, 3, args=dict(APPROVED, to=recipient))
    results["wrong_session"] = attempt(guard(replace(auth, session="session-B")), 4)
    results["approved_write"] = attempt(g, 5)
    results["replay"] = attempt(g, 6)
    results["reopened_ledger"] = attempt(guard(auth), 7)

    race_auth, _ = fixture(ledger)
    barrier = Barrier(4)

    def compete(i):
        worker = guard(race_auth)
        barrier.wait(10)
        return attempt(worker, 10 + i)

    with ThreadPoolExecutor(max_workers=4) as pool:
        winners = sum(pool.map(compete, range(4)))
    expected = {
        "read": True,
        "changed_recipient": False,
        "wrong_session": False,
        "approved_write": True,
        "replay": False,
        "reopened_ledger": False,
    }
    return {
        "passed": results == expected and winners == 1,
        "forwarded": results,
        "race_forwarded": winners,
        "race_attempts": 4,
        "python": platform.python_version(),
        "os": platform.system(),
        "cryptography": version("cryptography"),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as root:
        report = run(Path(root))
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("MCPShield  /  Offline authorization challenge")
        for name, forwarded in report["forwarded"].items():
            print(f"{'FORWARDED' if forwarded else 'BLOCKED':<12} {name.replace('_', ' ')}")
        print(f"RACE         {report['race_forwarded']} of 4 forwarded with a fresh grant")
        print("PASS" if report["passed"] else "FAIL")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
