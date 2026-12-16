# SPDX-License-Identifier: Apache-2.0
"""Linux-only lab. Expose a small read-only runtime, a script and explicit data mounts."""

import sys
from pathlib import Path


def sandbox(venv, script, mounts, *, provider=False):
    args = [
        "--die-with-parent",
        "--new-session",
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",  # noqa: S108 - private tmpfs inside the child mount namespace
    ]
    if not provider:
        args.append("--unshare-net")
    base = Path(sys.base_prefix).resolve()
    if not base.is_relative_to("/usr"):
        args.extend(["--ro-bind", str(base), str(base)])
    args.extend(["--ro-bind", str(venv), "/sdk", "--ro-bind", str(script), "/app.py"])
    for mode, source, target in mounts:
        args.extend([mode, str(source), target])
    return [*args, "--", "/sdk/bin/python", "-I", "/app.py"]
