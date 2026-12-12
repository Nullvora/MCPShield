# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Nullvora Inc.
"""Lock-backed pagination must not establish a partial or stale approval."""
import pytest

from mcpshield.models import ServerInventory
from mcpshield.pinning import build_lock
from mcpshield.proxy.policy import Policy
from test_adaptive_pinning import BASE, call, list_request, list_response, lock, policy
from test_runtime import jl, make_guard, sent_to_client, sent_to_server


def page(g, rid, cursor):
    g.handle_client(jl({"jsonrpc": "2.0", "id": rid, "method": "tools/list", "params": {"cursor": cursor}}))


def response(g, rid, tools, cursor):
    g.handle_server(jl({"jsonrpc": "2.0", "id": rid, "result": {"tools": tools, "nextCursor": cursor}}))


def blocked(g, out, rid):
    call(g, rid)
    assert sent_to_client(out)[-1]["result"]["isError"]
    assert all(m.get("id") != rid for m in sent_to_server(g))


@pytest.mark.parametrize("pin_policy", [Policy(require_pinned=True), policy()])
def test_full_sequence_required(pin_policy):
    g, out = make_guard(pin_policy, lock())
    list_request(g, 1)
    response(g, 1, [BASE], "next")
    blocked(g, out, 2)
    page(g, 3, "next")
    list_response(g, 3, [])
    call(g, 4)
    assert sent_to_server(g)[-1]["id"] == 4


@pytest.mark.parametrize("cursor", ["unexpected", "", None, 1, "x" * 4097])
def test_unsolicited_cursor_never_grants_trust(cursor):
    g, out = make_guard(policy(), lock())
    page(g, 1, cursor)
    assert sent_to_client(out)[-1]["error"]["code"] == -32000
    assert not sent_to_server(g)
    blocked(g, out, 2)


def test_cursor_replay_invalidates_sequence():
    g, out = make_guard(policy(), lock())
    list_request(g, 1)
    response(g, 1, [BASE], "next")
    page(g, 2, "next")
    page(g, 3, "next")
    assert sent_to_client(out)[-1]["error"]["code"] == -32000
    list_response(g, 2, [])
    assert sent_to_client(out)[-1]["error"]["code"] == -32000
    blocked(g, out, 4)


def test_notification_rejects_old_cursor():
    g, out = make_guard(policy(), lock())
    list_request(g, 1)
    response(g, 1, [BASE], "next")
    g.handle_server(jl({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}))
    page(g, 2, "next")
    assert sent_to_client(out)[-1]["error"]["code"] == -32000
    blocked(g, out, 3)


def test_cursor_cycle_clears_partial_inventory():
    g, out = make_guard(policy(), lock())
    list_request(g, 1)
    response(g, 1, [BASE], "next")
    page(g, 2, "next")
    response(g, 2, [], "next")
    assert sent_to_client(out)[-1]["result"] == {"tools": []}
    blocked(g, out, 3)


def test_timeout_cannot_restore_approval(monkeypatch):
    now = [100.0]
    monkeypatch.setattr("mcpshield.proxy.guard.time.monotonic", lambda: now[0])
    g, out = make_guard(policy(), lock())
    list_request(g, 1)
    response(g, 1, [BASE], "next")
    page(g, 2, "next")
    now[0] = 160.0
    list_response(g, 2, [])
    assert sent_to_client(out)[-1]["error"]["code"] == -32000
    blocked(g, out, 3)


def test_error_on_continuation_requires_restart():
    g, out = make_guard(policy(), lock())
    list_request(g, 1)
    response(g, 1, [BASE], "next")
    page(g, 2, "next")
    g.handle_server(jl({"jsonrpc": "2.0", "id": 2, "error": {"code": -32000, "message": "failed"}}))
    blocked(g, out, 3)
    list_request(g, 4)
    list_response(g, 4, [BASE])
    call(g, 5)
    assert sent_to_server(g)[-1]["id"] == 5


def test_overlapping_root_requests_preserve_new_generation():
    g, out = make_guard(policy(), lock())
    list_request(g, 1)
    list_request(g, 2)
    list_response(g, 2, [BASE])
    list_response(g, 1, [])
    assert sent_to_client(out)[-1]["error"]["code"] == -32000
    call(g, 3)
    assert sent_to_server(g)[-1]["id"] == 3


def test_duplicate_across_pages_invalidates_entire_inventory():
    other = {**BASE, "name": "other"}
    baseline = build_lock([ServerInventory(name="srv", target="t", transport="stdio", tools=[BASE, other])])
    g, out = make_guard(policy(), baseline)
    list_request(g, 1)
    response(g, 1, [BASE], "next")
    page(g, 2, "next")
    list_response(g, 2, [BASE, other])
    assert sent_to_client(out)[-1]["result"]["tools"] == []
    blocked(g, out, 3)


def test_page_limit(monkeypatch):
    monkeypatch.setattr("mcpshield.proxy.guard.PIN_LIST_MAX_PAGES", 2)
    g, out = make_guard(policy(), lock())
    list_request(g, 1)
    response(g, 1, [BASE], "a")
    page(g, 2, "a")
    response(g, 2, [], "b")
    assert sent_to_client(out)[-1]["result"] == {"tools": []}
    blocked(g, out, 3)


def test_monitor_invalid_cursor_is_observed_not_blocked():
    g, out = make_guard(Policy(mode="monitor", require_pinned=True), lock())
    page(g, 1, "unexpected")
    assert sent_to_server(g)[-1]["id"] == 1
    raw = jl({"jsonrpc": "2.0", "id": 1, "result": {"tools": [BASE]}})
    g.handle_server(raw)
    assert out.getvalue() == raw
    assert not g.pin_list_complete
    assert not g.tool_defs
