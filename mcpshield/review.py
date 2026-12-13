# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Nullvora Inc.
"""Offline, bounded comparison of two exact lock snapshots; never approves a lock."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcpshield.drift import evidence, file_digest, write_exclusive
from mcpshield.pinning import canonical, tool_digest

MAX_LOCK_BYTES = 8 * 1024 * 1024
MAX_REPORT_BYTES = 24 * 1024 * 1024
MAX_TOOLS = 4096


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate JSON key in lock")
        out[key] = value
    return out


def _invalid_constant(value: str) -> None:
    raise ValueError("non-finite JSON constant in lock")


def _snapshot(path: Path) -> tuple[bytes, dict[str, Any]]:
    with path.open("rb") as stream:
        raw = stream.read(MAX_LOCK_BYTES + 1)
    if len(raw) > MAX_LOCK_BYTES:
        raise ValueError("lock exceeds 8 MiB")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid_constant)
        if not isinstance(data, dict) or type(data.get("lockVersion")) is not int or data["lockVersion"] != 1:
            raise ValueError("invalid lock version")
        servers = data.get("servers")
        if not isinstance(servers, dict) or len(servers) > MAX_TOOLS:
            raise ValueError("invalid or oversized server map")
        total = 0
        for name, server in servers.items():
            if not name or not isinstance(server, dict) or not isinstance(server.get("tools"), dict):
                raise ValueError("invalid server record")
            total += len(server["tools"])
            if total > MAX_TOOLS:
                raise ValueError("lock exceeds 4096 tools")
            for tool_name, pin in server["tools"].items():
                if (not tool_name or not isinstance(pin, dict) or not isinstance(pin.get("definition"), dict)
                        or pin["definition"].get("name") != tool_name
                        or pin.get("digest") != tool_digest(pin["definition"])):
                    raise ValueError("invalid pinned definition")
        # Reject non-finite values produced by overflowing exponent syntax.
        json.dumps(data, ensure_ascii=True, allow_nan=False)
    except (RecursionError, UnicodeError, OverflowError) as exc:
        raise ValueError("uninterpretable lock JSON") from exc
    return raw, data


def _metadata(obj: dict[str, Any], exclude: str) -> dict[str, Any]:
    return {key: value for key, value in obj.items() if key != exclude}


def review(current: Path, candidate: Path, output: Path, include_text: bool = False) -> dict[str, Any]:
    """Write one ASCII JSON report. Default omits names, values and raw definitions."""
    from mcpshield.drift import digest

    a_raw, a = _snapshot(current)
    b_raw, b = _snapshot(candidate)
    counts = {"added": 0, "removed": 0, "changed": 0, "unchanged": 0}
    records = []
    for server_name in sorted(a["servers"].keys() | b["servers"].keys()):
        before = a["servers"].get(server_name)
        after = b["servers"].get(server_name)
        old_tools = before["tools"] if before is not None else {}
        new_tools = after["tools"] if after is not None else {}
        old_meta = _metadata(before, "tools") if before is not None else None
        new_meta = _metadata(after, "tools") if after is not None else None
        server_record: dict[str, Any] = {
            "server_hash": digest(server_name),
            "status": "added" if before is None else "removed" if after is None else "present",
            "metadata_changed": canonical(old_meta) != canonical(new_meta),
            "before_metadata_hash": digest(old_meta),
            "after_metadata_hash": digest(new_meta),
            "tools": [],
        }
        if include_text:
            server_record["server"] = server_name
            if server_record["metadata_changed"]:
                server_record["before_metadata"] = old_meta
                server_record["after_metadata"] = new_meta
        for name in sorted(old_tools.keys() | new_tools.keys()):
            old_pin, new_pin = old_tools.get(name), new_tools.get(name)
            old_def = old_pin["definition"] if old_pin is not None else None
            new_def = new_pin["definition"] if new_pin is not None else None
            if old_pin is None:
                status = "added"
            elif new_pin is None:
                status = "removed"
            elif canonical(old_pin) != canonical(new_pin):
                status = "changed"
            else:
                status = "unchanged"
            counts[status] += 1
            if status == "unchanged":
                continue
            record: dict[str, Any] = {
                "tool_hash": digest(name), "status": status,
                "before_hash": digest(old_def) if old_def is not None else None,
                "after_hash": digest(new_def) if new_def is not None else None,
                "before_entry_hash": digest(old_pin) if old_pin is not None else None,
                "after_entry_hash": digest(new_pin) if new_pin is not None else None,
            }
            if old_pin is not None and new_def is not None:
                record["evidence"] = evidence(old_pin, new_def)
            if include_text:
                record.update(tool=name, before_entry=old_pin, after_entry=new_pin)
            server_record["tools"].append(record)
        if server_record["status"] != "present" or server_record["metadata_changed"] or server_record["tools"]:
            records.append(server_record)

    top_before, top_after = _metadata(a, "servers"), _metadata(b, "servers")
    report: dict[str, Any] = {
        "review_version": 1,
        "current_sha256": file_digest(a_raw), "candidate_sha256": file_digest(b_raw),
        "contains_raw_metadata": include_text,
        "trust_decision": "not_approved",
        "summary": counts,
        "lock_metadata_changed": canonical(top_before) != canonical(top_after),
        "before_lock_metadata_hash": digest(top_before),
        "after_lock_metadata_hash": digest(top_after),
        "servers": records,
    }
    if include_text and report["lock_metadata_changed"]:
        report["before_lock_metadata"] = top_before
        report["after_lock_metadata"] = top_after
    payload = (json.dumps(report, ensure_ascii=True, indent=2, allow_nan=False) + "\n").encode("ascii")
    if len(payload) > MAX_REPORT_BYTES:
        raise ValueError("review report exceeds 24 MiB; review smaller locks")
    write_exclusive(output, payload)
    return report
