# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Nullvora Inc.
import copy
import json

import pytest
from click.testing import CliRunner

from mcpshield.cli import cli
from mcpshield.drift import file_digest
from mcpshield.pinning import tool_digest
from mcpshield.review import review
from test_adaptive_pinning import lock


def write_pair(tmp_path, old, new):
    a, b, out = (tmp_path / name for name in ("a.lock", "b.lock", "review.json"))
    a.write_text(json.dumps(old), encoding="utf-8")
    b.write_text(json.dumps(new), encoding="utf-8")
    return a, b, out


def test_review_direction_and_exact_bytes(tmp_path):
    old = lock()
    new = copy.deepcopy(old)
    pin = new["servers"]["srv"]["tools"]["echo"]
    pin["definition"]["description"] = "private-marker\x1b[31m\u202e"
    pin["digest"] = tool_digest(pin["definition"])
    a, b, out = write_pair(tmp_path, old, new)
    before, after = a.read_bytes(), b.read_bytes()
    result = CliRunner().invoke(cli, ["review-lock", str(a), str(b), str(out)])
    assert result.exit_code == 0, result.output
    report = json.loads(out.read_text())
    assert report["current_sha256"] == file_digest(before)
    assert report["candidate_sha256"] == file_digest(after)
    assert report["trust_decision"] == "not_approved"
    assert report["summary"] == {"added": 0, "removed": 0, "changed": 1, "unchanged": 0}
    assert report["servers"][0]["tools"][0]["evidence"]["directional"]["severity"] == "high"
    assert "private-marker" not in out.read_text()
    assert "private-marker" not in result.output
    assert a.read_bytes() == before and b.read_bytes() == after
    with pytest.raises(FileExistsError):
        review(a, b, out, True)
    raw_path = tmp_path / "raw.json"
    review(a, b, raw_path, True)
    raw = raw_path.read_bytes()
    assert b"private-marker" in raw and b"\\u001b" in raw and b"\\u202e" in raw
    assert b"\x1b" not in raw
    assert json.loads(raw)["contains_raw_metadata"] is True


def test_added_removed_and_server_metadata(tmp_path):
    old = lock()
    new = copy.deepcopy(old)
    server = new["servers"]["srv"]
    pin = server["tools"].pop("echo")
    pin["definition"]["name"] = "other"
    pin["digest"] = tool_digest(pin["definition"])
    server["tools"]["other"] = pin
    server["target"] = "private-endpoint"
    a, b, out = write_pair(tmp_path, old, new)
    report = review(a, b, out)
    assert report["summary"]["added"] == report["summary"]["removed"] == 1
    assert report["servers"][0]["metadata_changed"]
    assert "private-endpoint" not in out.read_text()


@pytest.mark.parametrize("raw", [
    '{"lockVersion":1,"lockVersion":1,"servers":{}}',
    '{"lockVersion":true,"servers":{}}',
    '{"lockVersion":1,"servers":{},"x":NaN}',
    '{"lockVersion":1,"servers":{},"x":1e999}',
    '{"lockVersion":1,"servers":{"srv":{"tools":{"x":{"definition":{"name":"x"},"digest":"bad"}}}}}',
])
def test_invalid_lock_no_report(tmp_path, raw):
    a, b, out = write_pair(tmp_path, lock(), lock())
    b.write_text(raw, encoding="utf-8")
    result = CliRunner().invoke(cli, ["review-lock", str(a), str(b), str(out)])
    assert result.exit_code != 0
    assert not out.exists()


def test_input_and_output_bounds(tmp_path, monkeypatch):
    a, b, out = write_pair(tmp_path, lock(), lock())
    monkeypatch.setattr("mcpshield.review.MAX_REPORT_BYTES", 1)
    with pytest.raises(ValueError, match="review report exceeds"):
        review(a, b, out)
    assert not out.exists()
    monkeypatch.setattr("mcpshield.review.MAX_LOCK_BYTES", 1)
    with pytest.raises(ValueError, match="lock exceeds"):
        review(a, b, out)
    assert not out.exists()


def test_cannot_overwrite_inputs(tmp_path):
    a, b, _ = write_pair(tmp_path, lock(), lock())
    original = a.read_bytes()
    with pytest.raises(FileExistsError):
        review(a, b, a)
    assert a.read_bytes() == original
