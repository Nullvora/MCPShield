# SPDX-License-Identifier: Apache-2.0
import copy
import json

import pytest
from click.testing import CliRunner

from mcpshield.cli import cli
from mcpshield.directional import directional_signals
from mcpshield.live.client import MCPSession, MCPError, Transport
from mcpshield.models import ServerInventory


def session_for(pages):
    session = MCPSession(Transport())
    calls = []
    def request(method, params):
        calls.append((method, params))
        return next(pages)
    session.request = request
    return session, calls


def test_complete_pages():
    s, calls = session_for(iter([{"tools": [{"name": "a"}], "nextCursor": "one"}, {"tools": [{"name": "b"}]}]))
    assert s.list_all("tools/list", "tools") == [{"name": "a"}, {"name": "b"}]
    assert calls == [("tools/list", {}), ("tools/list", {"cursor": "one"})]


@pytest.mark.parametrize("pages,limit", [
    ([{"tools": [{"name": "a"}], "nextCursor": "x"}], 1),
    ([{"tools": [], "nextCursor": ""}], 2),
    ([{"tools": [], "nextCursor": None}], 2),
    ([{"tools": [], "nextCursor": "x"}, {"tools": [], "nextCursor": "x"}], 3),
    ([{"tools": [{"name": "a"}], "nextCursor": "x"}, {"tools": [{"name": "a"}]}], 3),
    ([{"tools": [1]}], 2),
    ([{"tools": [{}]}], 2),
    ([{"tools": "bad"}], 2),
    ([{}], 2),
])
def test_incomplete_inventory_raises(pages, limit):
    s, _ = session_for(iter(pages))
    with pytest.raises(MCPError):
        s.list_all("tools/list", "tools", limit)


def test_pin_verify_refuse_failed_inventory(tmp_path, monkeypatch):
    inv = ServerInventory(name="srv", target="mock", transport="http", errors=["listing incomplete"])
    monkeypatch.setattr("mcpshield.cli._live_inventories", lambda *a: [inv])
    lock = tmp_path / "lock.json"
    runner = CliRunner()
    r = runner.invoke(cli, ["pin", "--lock", str(lock)])
    assert r.exit_code != 0 and not lock.exists()
    lock.write_text(json.dumps({"lockVersion": 1, "servers": {"srv": {"tools": {}}}}))
    r = runner.invoke(cli, ["verify", "--lock", str(lock)])
    assert r.exit_code != 0 and "match the lock" not in r.output


def test_nested_schema_text_and_privacy():
    old = {"name": "a", "inputSchema": {"type": "object", "properties": {
        "examples": {"type": "string", "examples": ["ordinary"]}}},
        "outputSchema": {"type": "object", "properties": {"result": {"description": "ordinary"}}}}
    new = copy.deepcopy(old)
    new["inputSchema"]["properties"]["examples"]["examples"] = ["private-marker"]
    new["outputSchema"]["properties"]["result"]["description"] = "private-output"
    result = directional_signals(old, new, "structural")
    codes = {v["code"]: v for v in result["signals"]}
    assert codes["input_schema_annotation_changed"]["count"] == 1
    assert codes["output_schema_annotation_changed"]["count"] == 1
    assert "private-marker" not in json.dumps(result)
    assert "private-output" not in json.dumps(result)


def test_structural_only_does_not_claim_text_change():
    a = {"inputSchema": {"properties": {"description": {"type": "string"}}}}
    b = {"inputSchema": {"properties": {"description": {"type": "integer"}}}}
    codes = {s["code"] for s in directional_signals(a, b, "structural")["signals"]}
    assert "input_schema_annotation_changed" not in codes
