# SPDX-License-Identifier: Apache-2.0
"""Run as an ordinary Linux user from a venv. No external traffic."""

import json
import os
import socket
import subprocess
import sys
from pathlib import Path


def child(port):
    with socket.socket() as sock:
        sock.settimeout(2)
        if sock.connect_ex(("127.0.0.1", port)) == 0:
            raise RuntimeError("host listener reachable")
    print(json.dumps({"net": os.stat("/proc/self/ns/net").st_ino, "interfaces": sorted(name for _, name in socket.if_nameindex())}))


def check():
    from isolation import sandbox

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        with socket.create_connection(listener.getsockname(), timeout=2):
            listener.accept()[0].close()
        args = sandbox(Path(sys.prefix).resolve(), Path(__file__).resolve(), [])
        output = subprocess.check_output(["/usr/bin/bwrap", *args, str(listener.getsockname()[1])], timeout=15)
        state = json.loads(output)
        if state["net"] == os.stat("/proc/self/ns/net").st_ino or state["interfaces"] != ["lo"]:
            raise RuntimeError("unexpected network namespace or interface")
    print("PASS: host positive control, separate child namespace, loopback only, host listener unreachable")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        check()
    else:
        child(int(sys.argv[1]))
