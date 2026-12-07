# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Nullvora Inc.
import os
import subprocess
import sys


def test_report_confirmation_with_legacy_console_encoding(fixtures, tmp_path):
    report = tmp_path / "report.html"
    env = {**os.environ, "PYTHONIOENCODING": "cp1252:strict", "PYTHONUTF8": "0"}
    completed = subprocess.run(
        [sys.executable, "-m", "mcpshield", "scan", str(fixtures / "vulnerable_config.json"),
         "--fail-on", "none", "--html", str(report)],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=30, check=False,
    )
    assert completed.returncode == 0, completed.stderr.decode("cp1252", errors="replace")
    assert report.is_file()
    assert "<html" in report.read_text(encoding="utf-8")
    assert b"HTML report:" in completed.stdout or b"html report:" in completed.stdout.lower()
