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


# Only traverse recognized schema-node positions; property names are not keywords.
# Values under examples/default/const may themselves contain arbitrary objects.
TEXT_KEYS = frozenset({"description", "title", "examples", "default", "const", "markdownDescription", "$comment"})
SCHEMA_MAPS = frozenset({"properties", "patternProperties", "$defs", "definitions", "dependentSchemas"})
SCHEMA_SINGLE = frozenset({"items", "additionalProperties", "unevaluatedProperties", "unevaluatedItems",
                           "contains", "propertyNames", "not", "if", "then", "else", "additionalItems"})
SCHEMA_ARRAYS = frozenset({"allOf", "anyOf", "oneOf", "prefixItems"})


def _schema_text(schema: Any) -> dict[tuple[str, ...], Any] | None:
    """Bounded collection of annotations at recognized schema positions, never logged."""
    result: dict[tuple[str, ...], Any] = {}
    stack: list[tuple[tuple[str, ...], Any]] = [((), schema)]
    visited = 0
    while stack:
        path, node = stack.pop()
        visited += 1
        if visited > 4096 or len(path) > 128 or len(stack) > 4096:
            return None
        if not isinstance(node, dict):
            continue
        for key, value in node.items():
            if key in TEXT_KEYS:
                result[path + (key,)] = value
            elif key in SCHEMA_MAPS and isinstance(value, dict):
                if len(value) + len(stack) > 4096:
                    return None
                stack.extend((path + (key, name), child) for name, child in value.items())
            elif key in SCHEMA_SINGLE and isinstance(value, dict):
                stack.append((path + (key,), value))
            elif key in SCHEMA_ARRAYS or key == "items":
                if isinstance(value, list):
                    if len(value) + len(stack) > 4096:
                        return None
                    stack.extend((path + (key, str(index)), child) for index, child in enumerate(value))
    return result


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

    for field, prefix in (("inputSchema", "input"), ("outputSchema", "output")):
        if not _changed(old.get(field, MISSING), live.get(field, MISSING)):
            continue
        before_text = _schema_text(old.get(field))
        after_text = _schema_text(live.get(field))
        if before_text is None or after_text is None:
            add(prefix + "_schema_text_comparison_incomplete", "high")
            continue
        keys = before_text.keys() | after_text.keys()
        count = sum(_changed(before_text.get(k, MISSING), after_text.get(k, MISSING)) for k in keys)
        if count:
            add(prefix + "_schema_annotation_changed", "medium", count)

    if classification == "other_metadata":
        add("other_metadata_changed", "medium")
    ordered = [signals[k] for k in sorted(signals)]
    return {"version": 1, "severity": max((s["severity"] for s in ordered), key=LEVEL.__getitem__, default="none"),
            "signals": ordered}
