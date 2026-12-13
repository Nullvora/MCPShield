# SPDX-License-Identifier: Apache-2.0
import json

import pytest

from mcpshield.proxy.policy import Policy, argument_digest
from test_runtime import jl, make_guard, sent_to_client, sent_to_server


APPROVED = {"recipient": "finance@example.com", "subject": "Synthetic report", "amount": 1}


def configured(mode="enforce"):
    return Policy.from_dict({"mode": mode, "arguments": {"exact_per_tool_sha256": {"send_report": [argument_digest(APPROVED)]}}})


def call(g, rid, name, args):
    g.handle_client(jl({"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {"name": name, "arguments": args}}))


@pytest.mark.parametrize("change", [{"recipient": "other@example.org"}, {"extra": True}, {"amount": True}, {"amount": 1.0}])
def test_modified_invocation_blocked(change):
    g, out = make_guard(configured())
    call(g, 1, "send_report", {**APPROVED, **change})
    assert sent_to_server(g) == []
    reply = sent_to_client(out)[-1]
    assert reply["result"]["isError"]
    assert "explicitly allowed invocation" in json.dumps(reply)
    assert "other@example.org" not in json.dumps(reply)


def test_exact_invocation_and_unconstrained_tool():
    g, _ = make_guard(configured())
    call(g, 1, "send_report", dict(reversed(list(APPROVED.items()))))
    call(g, 2, "read_report", {})
    assert [m["id"] for m in sent_to_server(g)] == [1, 2]


def test_exact_constraint_does_not_override_existing_denial():
    args = {"path": "~/.ssh/id_rsa"}
    p = Policy.from_dict({"arguments": {"exact_per_tool_sha256": {"read_report": [argument_digest(args)]}}})
    g, out = make_guard(p)
    call(g, 1, "read_report", args)
    assert not sent_to_server(g) and sent_to_client(out)[-1]["result"]["isError"]


def test_monitor_forwards_and_empty_list_denies():
    g, out = make_guard(configured("monitor"))
    call(g, 1, "send_report", {})
    assert sent_to_server(g)[0]["id"] == 1 and not out.getvalue()
    p = Policy.from_dict({"arguments": {"exact_per_tool_sha256": {"send_report": []}}})
    g, out = make_guard(p)
    call(g, 2, "send_report", APPROVED)
    assert not sent_to_server(g) and sent_to_client(out)[-1]["result"]["isError"]


@pytest.mark.parametrize("value", [None, [], {"x": "sha256:bad"}, {"x": ["bad"]}, {"": []}, {"x": [True]}])
def test_invalid_constraints_fail_configuration(value):
    with pytest.raises(ValueError):
        Policy.from_dict({"arguments": {"exact_per_tool_sha256": value}})
