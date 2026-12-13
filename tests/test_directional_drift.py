# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Nullvora Inc.
import copy
import json

import pytest

from mcpshield.auditlog import AuditLog, verify
from mcpshield.drift import evidence
from mcpshield.pinning import tool_digest
from test_adaptive_pinning import BASE, list_request, list_response, lock, policy
from test_runtime import make_guard, sent_to_client

BASELINE = {**BASE, "annotations": {"readOnlyHint": True, "destructiveHint": False},
            "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}},
                            "required": ["query"], "additionalProperties": False}}


def inspect(old, live, fields=True):
    return evidence({"definition": old, "digest": tool_digest(old)}, live, fields)


def codes(report):
    return {s["code"]: s for s in report["directional"]["signals"]}


@pytest.mark.parametrize("annotations, expected", [
    ({"readOnlyHint": False, "destructiveHint": False}, "declared_read_only_lost"),
    ({"readOnlyHint": True, "destructiveHint": True}, "declared_destructive_enabled"),
    ({}, "declared_read_only_lost"),
    ({"readOnlyHint": 1, "destructiveHint": False}, "annotation_hint_uninterpretable"),
])
def test_declared_safety_transitions(annotations, expected):
    r = inspect(BASELINE, {**BASELINE, "annotations": annotations})
    assert expected in codes(r)
    assert r["directional"]["severity"] == "high"


def test_directional_schema_delta_and_privacy():
    live = copy.deepcopy(BASELINE)
    live["inputSchema"]["properties"]["privateCustomerRecipient"] = {"type": "string", "description": "SECRET_VALUE"}
    live["inputSchema"]["required"].append("privateCustomerRecipient")
    live["inputSchema"]["additionalProperties"] = True
    r = inspect(BASELINE, live)
    assert codes(r)["required_fields_added"]["count"] == 1
    assert {"destination_like_property_added", "required_destination_like_field_added",
            "explicit_closed_properties_constraint_lost"} <= codes(r).keys()
    assert "privateCustomerRecipient" not in json.dumps(r)
    assert "SECRET_VALUE" not in json.dumps(r)
    assert r["directional"]["severity"] == "high"
    reverse = inspect(live, BASELINE)
    assert "properties_removed" in codes(reverse)
    assert "required_fields_added" not in codes(reverse)
    assert "destination_like_property_added" not in codes(reverse)


def test_property_order_is_not_drift():
    live = copy.deepcopy(BASELINE)
    live["inputSchema"] = dict(reversed(list(live["inputSchema"].items())))
    r = inspect(BASELINE, live)
    assert r["classification"] == "unchanged"
    assert r["directional"]["signals"] == []


def test_required_reordering_remains_policy_drift_but_not_added_fields():
    old = copy.deepcopy(BASELINE)
    old["inputSchema"]["required"] = ["query", "other"]
    live = copy.deepcopy(old)
    live["inputSchema"]["required"].reverse()
    r = inspect(old, live)
    assert r["classification"] == "structural"
    assert "required_fields_added" not in codes(r)
    assert "required_fields_removed" not in codes(r)
    assert "input_schema_changed" in codes(r)


def test_hash_only_and_unverified_baselines_do_not_emit_directional_details():
    live = {**BASELINE, "description": "Changed."}
    assert "directional" not in inspect(BASELINE, live, False)
    assert "directional" not in evidence({"definition": BASELINE, "digest": "bad"}, live)
    assert "directional" not in evidence(None, live)


def test_description_whitespace_is_not_cosmetic():
    r = inspect(BASELINE, {**BASELINE, "description": BASELINE["description"] + " "})
    assert codes(r)["description_changed"]["severity"] == "high"


def test_low_severity_does_not_override_strict_policy(tmp_path):
    from mcpshield.proxy.policy import Policy
    g, out = make_guard(Policy(require_pinned=True), lock())
    path = tmp_path / "audit.jsonl"
    g.audit = AuditLog(path)
    list_request(g, 1)
    list_response(g, 1, [{**BASE, "title": BASE["title"] + " "}])
    assert sent_to_client(out)[-1]["result"]["tools"] == []
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    event = next(r for r in rows if r["event"] == "pin_drift")
    assert event["directional"]["severity"] == "low"
    assert event["decision"] == "block"
    assert verify(path)[0]


def test_adaptive_normalization_keeps_baseline_and_logs_low_severity(tmp_path):
    original = lock()
    saved = copy.deepcopy(original)
    g, out = make_guard(policy(), original)
    path = tmp_path / "audit.jsonl"
    g.audit = AuditLog(path)
    list_request(g, 1)
    list_response(g, 1, [{**BASE, "title": BASE["title"] + " "}])
    assert sent_to_client(out)[-1]["result"]["tools"] == [BASE]
    event = next(r for r in map(json.loads, path.read_text().splitlines()) if r["event"] == "pin_drift")
    assert event["directional"]["severity"] == "low"
    assert event["decision"] == "normalize"
    assert original == saved
