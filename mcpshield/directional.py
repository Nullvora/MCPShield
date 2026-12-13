# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Nullvora Inc.
"""Conservative baseline-relative triage signals, not a trust or schema-subsumption engine."""
from __future__ import annotations

import re
from typing import Any

from mcpshield.pinning import canonical

DESTINATION_TOKENS = frozenset({"recipient", "destination", "endpoint", "url", "uri", "webhook", "host", "email", "address", "target"})
LEVEL = {"none": 0, "low": 1, "medium": 2, "high": 3}
MISSING = object()


def _changed(a: Any, b: Any) -> bool:
    if a is MISSING or b is MISSING:
        return a is not b
    return canonical(a) != canonical(b)


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _required(schema: dict[str, Any]) -> set[str] | None:
    value = schema.get("required", [])
    if not isinstance(value, list) or any(not isinstance(x, str) for x in value):
        return None
    if len(set(value)) != len(value):
        return None
    return set(value)


def _destination(name: str) -> bool:
    words = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    return bool(set(re.findall(r"[a-z0-9]+", words.lower())) & DESTINATION_TOKENS)


def directional_signals(old: dict[str, Any], live: dict[str, Any], classification: str) -> dict[str, Any]:
    """Return bounded fixed codes/counts only. Never disclose property names or text."""
    signals: dict[str, dict[str, Any]] = {}

    def add(code: str, severity: str, count: int | None = None) -> None:
        signals[code] = {"code": code, "severity": severity}
        if count is not None:
            signals[code]["count"] = count

    for field, code in (("description", "description_changed"), ("name", "tool_name_changed"),
                        ("outputSchema", "output_schema_changed")):
        if _changed(old.get(field, MISSING), live.get(field, MISSING)):
            add(code, "high" if field != "outputSchema" else "medium")
    if _changed(old.get("title", MISSING), live.get("title", MISSING)):
        add("title_changed", "low" if classification == "cosmetic_title" else "medium")

    a_raw, b_raw = old.get("annotations", MISSING), live.get("annotations", MISSING)
    if _changed(a_raw, b_raw):
        add("annotations_changed", "medium")
        a, b = _mapping(a_raw), _mapping(b_raw)
        if (a_raw is not MISSING and not isinstance(a_raw, dict)) or (b_raw is not MISSING and not isinstance(b_raw, dict)):
            add("annotations_uninterpretable", "high")
        for key in ("readOnlyHint", "destructiveHint", "openWorldHint", "idempotentHint"):
            before, after = a.get(key, MISSING), b.get(key, MISSING)
            if not _changed(before, after):
                continue
            if any(x is not MISSING and type(x) is not bool for x in (before, after)):
                add("annotation_hint_uninterpretable", "high")
            if key in ("readOnlyHint", "idempotentHint") and before is True and after is not True:
                add("declared_" + ("read_only" if key == "readOnlyHint" else "idempotence") + "_lost", "high")
            elif key in ("destructiveHint", "openWorldHint"):
                if after is True and before is not True:
                    add("declared_" + ("destructive" if key == "destructiveHint" else "open_world") + "_enabled", "high")
                elif before is False and after is not False:
                    add("declared_" + ("non_destructive" if key == "destructiveHint" else "closed_world") + "_lost", "high")

    a_raw, b_raw = old.get("inputSchema", MISSING), live.get("inputSchema", MISSING)
    if _changed(a_raw, b_raw):
        add("input_schema_changed", "medium")
        if not isinstance(a_raw, dict) or not isinstance(b_raw, dict):
            add("input_schema_uninterpretable", "high")
        else:
            a, b = a_raw, b_raw
            ar, br = _required(a), _required(b)
            if ar is None or br is None:
                add("required_fields_uninterpretable", "high")
            else:
                if br - ar:
                    add("required_fields_added", "high", len(br - ar))
                    if any(_destination(n) for n in br - ar):
                        add("required_destination_like_field_added", "high")
                if ar - br:
                    add("required_fields_removed", "medium", len(ar - br))
            ap, bp = a.get("properties", {}), b.get("properties", {})
            if not isinstance(ap, dict) or not isinstance(bp, dict):
                add("properties_uninterpretable", "high")
            else:
                added, removed = bp.keys() - ap.keys(), ap.keys() - bp.keys()
                if added:
                    add("properties_added", "medium", len(added))
                    if any(_destination(n) for n in added):
                        add("destination_like_property_added", "high")
                if removed:
                    add("properties_removed", "medium", len(removed))
                if any(_changed(ap[k], bp[k]) for k in ap.keys() & bp.keys()):
                    add("existing_property_definition_changed", "medium")
            if a.get("additionalProperties", MISSING) is False and b.get("additionalProperties", MISSING) is not False:
                add("explicit_closed_properties_constraint_lost", "high")
            ignored = {"properties", "required", "additionalProperties"}
            if _changed({k: v for k, v in a.items() if k not in ignored},
                        {k: v for k, v in b.items() if k not in ignored}):
                add("other_schema_constraints_changed", "medium")

    if classification == "other_metadata":
        add("other_metadata_changed", "medium")
    ordered = [signals[k] for k in sorted(signals)]
    return {"version": 1, "severity": max((s["severity"] for s in ordered), key=LEVEL.__getitem__, default="none"),
            "signals": ordered}
