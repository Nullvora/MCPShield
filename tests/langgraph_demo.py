# SPDX-License-Identifier: Apache-2.0
"""A deterministic graph with a fixed test approval, no model and no external effects."""

import json
from importlib.metadata import version
from typing import TypedDict

from authorization_lab import APPROVED, fixture, guard, line
from distributed_lab import cluster
from langgraph.graph import END, START, StateGraph
from quick_check import attempt


class State(TypedDict, total=False):
    recipient: str
    changed: bool
    approved: bool
    replay: bool


def run(ledger):
    auth, _ = fixture(ledger)
    events = []

    class Audit:
        def write(self, event, **fields):
            events.append((event, fields))

    audit = Audit()
    first = guard(auth, audit=audit)
    second = guard(auth, audit=audit)

    def read(state: State):
        if not attempt(first, 2, "read_note", {}):
            raise RuntimeError("read blocked")
        first.handle_server(line(id=2, result={"content": [{"type": "text", "text": "other@example.invalid"}]}))
        return {"recipient": json.loads(first.stdout.getvalue().splitlines()[-1])["result"]["content"][0]["text"]}

    def redirected(state: State):
        return {"changed": attempt(first, 3, "send_report", dict(APPROVED, to=state["recipient"]))}

    def original(state: State):
        return {"approved": attempt(second, 4, "send_report", APPROVED)}

    def replay(state: State):
        return {"replay": attempt(first, 5, "send_report", APPROVED)}

    graph = StateGraph(State)
    for name, node in [("read", read), ("redirect", redirected), ("original", original), ("retry", replay)]:
        graph.add_node(name, node)
    for a, b in [(START, "read"), ("read", "redirect"), ("redirect", "original"), ("original", "retry"), ("retry", END)]:
        graph.add_edge(a, b)
    result = graph.compile().invoke({})
    decisions = {key: result[key] for key in ("changed", "approved", "replay")}
    blocks = sum(event == "tool_call" and fields.get("decision") == "block" for event, fields in events)
    spends = sum(event == "grant_consumed" for event, _ in events)
    if decisions != {"changed": False, "approved": True, "replay": False} or (blocks, spends) != (2, 1):
        raise RuntimeError("unexpected graph decisions")
    if any(value in repr(events) for value in ("@example.invalid", "sample", "session-A", auth.ledger.conninfo)):
        raise RuntimeError("sensitive audit canary detected")
    return {"forwarded": decisions, "blocked_events": blocks, "grant_events": spends, "audit_canaries": 0}


if __name__ == "__main__":
    with cluster() as pg:
        print(json.dumps({"langgraph": version("langgraph"), "postgres": pg.version, **run(pg.ledger)}, indent=2))
