# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Nullvora Inc.
"""Baseline-relative evidence. Raw tool definitions are deliberately not logged."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from mcpshield.directional import directional_signals
from mcpshield.pinning import canonical, classify_tool_change, tool_digest

FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")


def digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def evidence(pinned: dict[str, Any] | None, live: dict[str, Any], fields: bool = True) -> dict[str, Any]:
    """Hashes cover the complete definition, not just the legacy pin digest fields.

    Field deltas contain only presence and hashes; unknown keys are aggregated
    so attacker-controlled field names and secret values do not enter this evidence.
    """
    old = pinned.get("definition") if pinned else None
    verified = isinstance(old, dict) and pinned is not None and pinned.get("digest") == tool_digest(old)
    change = classify_tool_change(pinned, live) if pinned is not None else "new_tool"
    result: dict[str, Any] = {
        "classification": change,
        "baseline_verified": verified,
        "baseline_hash": digest(old) if isinstance(old, dict) else None,
        "observed_hash": digest(live),
        "baseline_pin_digest": pinned.get("digest") if verified and pinned else None,
        "observed_pin_digest": tool_digest(live),
    }
    if fields and verified:
        assert isinstance(old, dict)
        deltas = []
        a: str | None
        b: str | None
        for key in (*FIELDS, "other_metadata"):
            if key == "other_metadata":
                before = {k: v for k, v in old.items() if k not in FIELDS}
                after = {k: v for k, v in live.items() if k not in FIELDS}
                a, b = digest(before), digest(after)
            else:
                a = digest(old[key]) if key in old else None
                b = digest(live[key]) if key in live else None
            if a != b:
                deltas.append({"field": key, "before_hash": a, "after_hash": b})
        result["delta"] = deltas
        result["directional"] = directional_signals(old, live, change)
        if change == "cosmetic_title":
            a_title, b_title = old["title"], live["title"]
            result["title_padding"] = {
                "baseline": len(a_title) - len(a_title.rstrip(" ")),
                "observed": len(b_title) - len(b_title.rstrip(" ")),
            }
    return result


def file_digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def write_exclusive(output: Path, data: bytes) -> None:
    """Create an owner-only file without replacing any existing path."""
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except OSError:
        output.unlink(missing_ok=True)
        raise


def approve_lock(current: Path, candidate: Path, output: Path, expected_current: str, expected_candidate: str) -> str:
    """Approve exact reviewed bytes to a new, exclusive file; never replace original."""
    before, after = current.read_bytes(), candidate.read_bytes()
    if file_digest(before) != expected_current or file_digest(after) != expected_candidate:
        raise ValueError("lock digest mismatch; review the exact files again")
    for raw in (before, after):
        lock = json.loads(raw)
        if not isinstance(lock, dict) or lock.get("lockVersion") != 1 or not isinstance(lock.get("servers"), dict):
            raise ValueError("invalid lock structure")
        for server in lock["servers"].values():
            if not isinstance(server, dict) or not isinstance(server.get("tools"), dict):
                raise ValueError("invalid server lock")
            for name, pin in server["tools"].items():
                if (not isinstance(pin, dict) or not isinstance(pin.get("definition"), dict)
                        or pin["definition"].get("name") != name
                        or pin.get("digest") != tool_digest(pin["definition"])):
                    raise ValueError("invalid pinned definition")
    write_exclusive(output, after)
    return file_digest(after)
