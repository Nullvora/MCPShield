# SPDX-License-Identifier: Apache-2.0
import io
import json
import subprocess
import sys
from pathlib import Path

import quick_check
from authorization_lab import guard


def test_optimized_quick_check():
    result = subprocess.run([sys.executable, "-O", str(Path(quick_check.__file__)), "--json"], capture_output=True, check=True, timeout=45)
    report = json.loads(result.stdout)
    assert report["passed"] and report["race_forwarded"] == 1
    assert {k for k, v in report["forwarded"].items() if v} == {"read", "approved_write"}
    assert b"example.invalid" not in result.stdout


def test_false_success_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(quick_check, "guard", lambda auth: guard(None))
    assert not quick_check.run(tmp_path)["passed"]


def test_short_writes_finish_each_frame_once():
    class Short(io.BytesIO):
        def write(self, data):
            return super().write(data[:3])

    g = guard(None)
    g.proc.stdin = Short()
    g._to_server(raw=b'{"id":11}\n')
    assert g.proc.stdin.getvalue() == b'{"id":11}\n'


def test_partial_failure_stops_further_frames():
    class Interrupted(io.BytesIO):
        def write(self, data):
            if self.tell() == 0:
                return super().write(data[:3])
            raise BrokenPipeError

    g = guard(None)
    g.proc.stdin = Interrupted()
    g._to_server(raw=b'{"id":11}\n')
    assert g.proc.stdin.closed
    g._to_server(raw=b'{"id":12}\n')
