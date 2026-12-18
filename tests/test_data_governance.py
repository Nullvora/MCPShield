# SPDX-License-Identifier: Apache-2.0
"""Synthetic domain exposure, cross-server guarded dispatch and contract mutation."""
import copy
import io
import json
from types import SimpleNamespace
from concurrent.futures import ThreadPoolExecutor

import pytest

from authorization_lab import dispatch, line
from mcpshield.auditlog import AuditLog
from mcpshield.pinning import tool_digest
from mcpshield.proxy.governance import DataGovernance
from mcpshield.proxy.guard import StdioGuard
from mcpshield.proxy.policy import Policy, argument_digest


def tool(name):
    return {"name": name, "inputSchema": {"type": "object", "properties": {"body": {"type": "string"}}}}


HR, MARKETING, DIRECTORY, PUBLIC, INTERNAL, COMPOSE, UNKNOWN = [tool(n) for n in (
    "hr_read", "marketing_read", "directory_read", "write_public", "write_internal", "send_composed", "unmapped")]
DOMAINS = ["hr", "marketing", "directory"]


def rule(server, definition, *, reads=(), accepts=(), combinations=()):
    return {"server": server, "tool": definition["name"], "definition_sha256": argument_digest(definition),
            "reads": list(reads), "accepts": list(accepts), "forbidden_combinations": [list(x) for x in combinations]}


def contract():
    return {"version": 1, "domains": DOMAINS.copy(), "tools": [
        rule("source", HR, reads=["hr"], accepts=DOMAINS),
        rule("source", MARKETING, reads=["marketing"], accepts=DOMAINS),
        rule("source", DIRECTORY, reads=["directory"], accepts=DOMAINS),
        rule("sink", PUBLIC, accepts=["marketing"]),
        rule("sink", INTERNAL, accepts=DOMAINS),
        rule("sink", COMPOSE, accepts=["marketing", "directory"], combinations=[("marketing", "directory")]),
    ]}


def context(data=None):
    return DataGovernance(contract() if data is None else data, principal="researcher", root_session="run-1")


def guard(session, server, tools, *, live=None, **opts):
    pins = {t["name"]: {"digest": tool_digest(t), "definition": t} for t in tools}
    g = StdioGuard("synthetic", [], opts.pop("policy", Policy(require_pinned=True)),
                   lock={"servers": {server: {"tools": pins}}}, server_name=server,
                   stdin=io.BytesIO(), stdout=io.BytesIO(), governance=session, **opts)
    g.proc = SimpleNamespace(stdin=io.BytesIO())
    g.handle_client(line(id=1, method="tools/list"))
    g.handle_server(line(id=1, result={"tools": tools if live is None else live}))
    return g


def call(g, t, rid=2, **extra):
    return dispatch(g, {"body": "synthetic-confidential-CANARY"}, rid=rid, name=t["name"], **extra)


def test_cross_guard_public_destination_denied_after_hr_read(tmp_path):
    gov = context()
    audit = AuditLog(tmp_path / "audit.jsonl")
    source = guard(gov, "source", [HR, MARKETING, DIRECTORY], audit=audit)
    sink = guard(gov, "sink", [PUBLIC, INTERNAL, COMPOSE], audit=audit)
    assert call(source, MARKETING, 2)
    assert call(sink, PUBLIC, 2)
    assert call(source, HR, 3)
    # No result is required: conservatively record potentially exposed data at dispatch.
    assert gov.exposure == frozenset({"hr", "marketing"})
    assert not call(sink, PUBLIC, 3)
    assert call(sink, INTERNAL, 4)
    assert "contract_domain_denied" in audit.path.read_text()
    assert "synthetic-confidential-CANARY" not in audit.path.read_text()
    assert "researcher" not in audit.path.read_text()


@pytest.mark.parametrize("first,second", [(MARKETING, DIRECTORY), (DIRECTORY, MARKETING)])
def test_composition_denied_independently_permitted(first, second):
    gov = context()
    source = guard(gov, "source", [HR, MARKETING, DIRECTORY])
    sink = guard(gov, "sink", [PUBLIC, INTERNAL, COMPOSE])
    assert call(source, first, 2)
    assert call(sink, COMPOSE, 2)
    assert call(source, second, 3)
    assert not call(sink, COMPOSE, 3)
    assert b"contract_composition_denied" in sink.stdout.getvalue()


def test_hidden_unknown_and_metadata_not_forwarded():
    gov = context()
    source = guard(gov, "source", [HR, MARKETING, DIRECTORY, UNKNOWN])
    assert not call(source, UNKNOWN)
    assert not call(source, HR, rid=3, _meta={"claimed_domain": "marketing"})
    assert not gov.exposure


def test_full_definition_binding_rejects_nonpin_field_change():
    gov = context()
    changed = dict(HR, arbitrary_extension={"revision": 2})
    g = guard(gov, "source", [HR, MARKETING, DIRECTORY], live=[changed, MARKETING, DIRECTORY])
    assert not call(g, HR)
    assert not gov.exposure


def test_configuration_copy_and_concurrent_reads():
    data = contract()
    gov = context(data)
    data["tools"][0]["reads"].clear()
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda t: gov.decide("source", t["name"], t, commit=True), [HR, MARKETING]))
    assert results == [None, None]
    assert gov.exposure == frozenset({"hr", "marketing"})
    assert gov.decide("sink", PUBLIC["name"], PUBLIC, commit=True) == "contract_domain_denied"


@pytest.mark.parametrize("mutation", ["unknown_field", "unknown_domain", "duplicate_tool", "bad_digest", "bad_composition", "bool_version"])
def test_invalid_contract_rejected(mutation):
    c = contract()
    if mutation == "unknown_field":
        c["unrecognized"] = True
    elif mutation == "unknown_domain":
        c["tools"][0]["reads"] = ["secret"]
    elif mutation == "duplicate_tool":
        c["tools"].append(copy.deepcopy(c["tools"][0]))
    elif mutation == "bad_digest":
        c["tools"][0]["definition_sha256"] = "unreviewed"
    elif mutation == "bad_composition":
        c["tools"][-1]["forbidden_combinations"] = [["marketing"]]
    else:
        c["version"] = True
    with pytest.raises(ValueError):
        context(c)


@pytest.mark.parametrize("options", [{"policy": Policy(mode="monitor", require_pinned=True)},
    {"policy": Policy(require_pinned=True, pinning_mode="adaptive")},
    {"policy": Policy(require_pinned=True, allow_sampling=True)}, {"capture_arguments": True}])
def test_insecure_configuration_rejected(options):
    with pytest.raises(ValueError):
        guard(context(), "source", [HR, MARKETING, DIRECTORY], **options)


def test_policy_deny_not_recorded_and_session_cannot_be_cleared_by_tool():
    gov = context()
    rule_policy = Policy(require_pinned=True, deny_tools=[HR["name"]])
    g = guard(gov, "source", [HR, MARKETING, DIRECTORY], policy=rule_policy)
    assert not call(g, HR)
    assert not gov.exposure
    assert call(g, MARKETING, 3)
    g.handle_server(line(id=3, error={"code": -32000, "message": "failed"}))
    assert gov.exposure == frozenset({"marketing"})
    sink = guard(gov, "sink", [PUBLIC, INTERNAL, COMPOSE])
    assert call(sink, PUBLIC)
    assert json.loads(sink.proc.stdin.getvalue().splitlines()[-1])["params"]["name"] == PUBLIC["name"]


def test_governance_precedes_grant_consumption(tmp_path):
    from contextlib import closing
    import sqlite3
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from test_delegation import ARGS, TOOL, auth_for, child, root
    from mcpshield.proxy.delegation import SQLiteDelegationLedger, provision_delegation_ledger
    from authorization_lab import guard as authorization_guard

    c = contract()
    c["tools"].append(rule("lab", TOOL, accepts=[]))
    gov = DataGovernance(c, principal="human", root_session="session-A")
    source = guard(gov, "source", [HR, MARKETING, DIRECTORY])
    assert call(source, HR)
    db = tmp_path / "spent.sqlite"
    ledger = SQLiteDelegationLedger(db, provision_delegation_ledger(db))
    key = Ed25519PrivateKey.generate()
    parent = root(key)
    leaf = child(key, parent)
    auth = auth_for(ledger, key, (parent, leaf))
    g = authorization_guard(auth, live=TOOL, reviewed=TOOL, governance=gov)
    assert not dispatch(g, ARGS)
    with closing(sqlite3.connect(db)) as conn:
        assert conn.execute("SELECT * FROM used").fetchall() == []


def test_live_stdio_observed_effects():
    from governance_stdio_demo import run_demo
    result = run_demo()
    assert result["cross_domain_public_write_blocked"]
    assert result["public_writes"] == 1 and result["internal_writes"] == 1


def test_concurrent_exposure_during_grant_lookup_fails_final_decision(tmp_path):
    import sqlite3
    from contextlib import closing
    from dataclasses import replace
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from test_delegation import ARGS, TOOL, auth_for, child, root
    from mcpshield.proxy.delegation import SQLiteDelegationLedger, provision_delegation_ledger
    from authorization_lab import guard as authorization_guard

    c = contract()
    c["tools"].append(rule("lab", TOOL, accepts=[]))
    gov = DataGovernance(c, principal="human", root_session="session-A")
    source = guard(gov, "source", [HR, MARKETING, DIRECTORY])
    db = tmp_path / "spent.sqlite"
    ledger = SQLiteDelegationLedger(db, provision_delegation_ledger(db))
    key = Ed25519PrivateKey.generate()
    parent = root(key)
    leaf = child(key, parent)

    def lookup(_):
        assert call(source, HR)
        return parent, leaf

    auth = replace(auth_for(ledger, key, (parent, leaf)), lookup=lookup)
    g = authorization_guard(auth, live=TOOL, reviewed=TOOL, governance=gov)
    assert not dispatch(g, ARGS)
    with closing(sqlite3.connect(db)) as conn:
        # A legitimate grant may have been consumed before the final domain re-check.
        assert conn.execute("SELECT count(*) FROM used").fetchone()[0] == 2
    assert b"contract_domain_denied" in g.stdout.getvalue()
