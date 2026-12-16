# SPDX-License-Identifier: Apache-2.0
"""Run with python -I from an installed wheel. Write a shareable local summary."""

import hashlib
import json
import platform
import ssl
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from importlib.metadata import version
from pathlib import Path

from mcpshield.proxy import authorization, guard, policy, provider

ROOT = Path(__file__).resolve().parents[2]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    if not sys.flags.isolated or sys.platform != "linux":
        raise SystemExit("Use python -I on Linux with a fresh wheel installation")
    hashes = {}
    for module in (authorization, guard, policy, provider):
        installed = Path(module.__file__).resolve()
        source = ROOT / "mcpshield" / "proxy" / installed.name
        if source.resolve() == installed or digest(source) != digest(installed):
            raise SystemExit("Expected installed wheel matching the checkout")
        hashes[installed.name] = digest(installed)
    suites = ["test_authorization.py", "test_cedar_provider.py"]
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    changed = subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True)
    if changed:
        raise SystemExit("Use a clean checkout. Keep output outside the repository")
    with tempfile.TemporaryDirectory() as tmp:
        result = Path(tmp) / "results.xml"
        cmd = [sys.executable, "-I", "-m", "pytest", "-q", "--junitxml", str(result), *[str(ROOT / "tests" / name) for name in suites]]
        subprocess.run(cmd, check=True, timeout=120, cwd=tmp, stdout=sys.stderr)
        # Generated locally by pytest inside the private temporary directory.
        cases = ET.parse(result).findall(".//testcase")  # noqa: S314
        if len(cases) != 49 or any(c.find("skipped") is not None for c in cases):
            raise SystemExit("Expected 49 complete cases with zero skips")
    print(
        json.dumps(
            {
                "revision": revision,
                "os": platform.system(),
                "arch": platform.machine(),
                "python": platform.python_version(),
                "tls": ssl.OPENSSL_VERSION,
                "openssl_cli": subprocess.check_output(["openssl", "version"], text=True).strip(),
                "packages": {p: version(p) for p in ("nullvora-mcpshield", "cedarpy", "cryptography", "pytest")},
                "module_sha256": hashes,
                "passed": len(cases),
                "skipped": 0,
                "cases": sorted(c.attrib["name"] for c in cases),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
