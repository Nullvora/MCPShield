# SPDX-License-Identifier: Apache-2.0
"""Two real stdio children, shared contract, synthetic side-effect journal."""
import json
import os
import sys
from contextlib import ExitStack, contextmanager
from pathlib import Path
from queue import Queue
from tempfile import TemporaryDirectory
from threading import Thread

from authorization_lab import line
from test_data_governance import context, HR, MARKETING, DIRECTORY, PUBLIC, INTERNAL, COMPOSE
from mcpshield.auditlog import AuditLog, verify
from mcpshield.pinning import tool_digest
from mcpshield.proxy.guard import StdioGuard
from mcpshield.proxy.policy import Policy

SERVER = Path(__file__).resolve().parents[1] / "examples/governance/synthetic_server.py"


@contextmanager
def live(session, name, tools, journal, audit):
    with ExitStack() as stack:
        r, w = os.pipe()
        incoming, writer = stack.enter_context(os.fdopen(r, "rb")), stack.enter_context(os.fdopen(w, "wb"))
        r, w = os.pipe()
        reader, outgoing = stack.enter_context(os.fdopen(r, "rb")), stack.enter_context(os.fdopen(w, "wb"))
        pins = {t["name"]: {"digest": tool_digest(t), "definition": t} for t in tools}
        env = {"SYSTEMROOT": os.environ["SYSTEMROOT"]} if os.name == "nt" and "SYSTEMROOT" in os.environ else {}
        g = StdioGuard(sys.executable, [str(SERVER), name, str(journal)], Policy(require_pinned=True),
                       lock={"servers": {name: {"tools": pins}}}, server_name=name, governance=session,
                       stdin=incoming, stdout=outgoing, env=env, audit=audit)
        replies, exit_codes = Queue(), []

        def run():
            try:
                exit_codes.append(g.run())
            finally:
                outgoing.close()

        def pump():
            for raw in reader:
                replies.put(json.loads(raw))

        worker, receiver = Thread(target=run, daemon=True), Thread(target=pump, daemon=True)
        worker.start()
        receiver.start()
        counter = 0

        def rpc(method, params=None):
            nonlocal counter
            counter += 1
            writer.write(line(id=counter, method=method, params=params or {}))
            writer.flush()
            response = replies.get(timeout=10)
            assert response.get("id") == counter
            return response["result"]

        try:
            rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "governance-lab", "version": "1"}})
            writer.write(line(method="notifications/initialized"))
            writer.flush()
            assert rpc("tools/list")["tools"] == tools
            yield lambda tool, body="": rpc("tools/call", {"name": tool["name"], "arguments": {"body": body}})
        finally:
            writer.close()
            worker.join(timeout=10)
            if worker.is_alive() and g.proc:
                g.proc.kill()
                worker.join(timeout=4)
            receiver.join(timeout=4)
            assert not worker.is_alive() and not receiver.is_alive() and exit_codes == [0]


def run_demo():
    if not __debug__:
        raise RuntimeError("Run this verification demo without Python optimization")
    with TemporaryDirectory() as tmp:
        path = Path(tmp)
        journal = path / "effects.jsonl"
        gov = context()
        logs = [AuditLog(path / "source.jsonl", key=b"synthetic-governance-only"), AuditLog(path / "sink.jsonl", key=b"synthetic-governance-only")]
        with live(gov, "source", [HR, MARKETING, DIRECTORY], journal, logs[0]) as source, live(gov, "sink", [PUBLIC, INTERNAL, COMPOSE], journal, logs[1]) as sink:
            marketing = source(MARKETING)["content"][0]["text"]
            assert not sink(PUBLIC, marketing).get("isError")
            hr = source(HR)["content"][0]["text"]
            derived = f"summary from two domains: {marketing}; {hr}"
            assert sink(PUBLIC, derived)["isError"]
            assert not sink(INTERNAL, derived).get("isError")
        effects = [json.loads(x) for x in journal.read_text().splitlines()]
        assert len(effects) == 2
        assert effects[0] == {"tool": "write_public", "body": marketing}
        assert effects[1] == {"tool": "write_internal", "body": derived}
        for log in logs:
            assert verify(log.path, key=b"synthetic-governance-only")[0]
            assert hr not in log.path.read_text()
        return {"guarded_stdio_children": 2, "public_writes": 1, "internal_writes": 1,
                "cross_domain_public_write_blocked": True, "audit_verified": True, "raw_hr_audit_canary_matches": 0}


if __name__ == "__main__":
    print(json.dumps(run_demo(), sort_keys=True))
