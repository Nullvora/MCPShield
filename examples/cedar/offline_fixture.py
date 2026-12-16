# SPDX-License-Identifier: Apache-2.0
"""Generate one fixed synthetic approval with OpenSSL 3. No caller-selected action."""

import hashlib
import json
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def canonical(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode()


def digest(value):
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


def fixture(directory):
    # Deliberately independent of the guard's Python serialization and signing helpers.
    binding = {
        "principal": "alice",
        "session": "session-A",
        "audience": "reports",
        "server": "lab",
        "tool": "send_report",
        "definition_digest": digest({"name": "send_report", "inputSchema": {"properties": {"to": {"type": "string"}}, "type": "object"}}),
        "arguments_digest": digest({"body": ["sample", 1], "to": "review@example.invalid"}),
        "destination_digest": digest({"to": "review@example.invalid"}),
    }
    now = int(time.time())
    grant = {"grant_id": secrets.token_hex(16), "issued_at": now, "expires_at": now + 240}
    with tempfile.TemporaryDirectory() as tmp:
        private = Path(tmp) / "key.pem"
        payload = Path(tmp) / "payload"
        payload.write_bytes(b"Nullvora/MCPShield/invocation/v1\x00" + canonical({**binding, **grant}))
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", private], check=True)
        public = subprocess.check_output(["openssl", "pkey", "-in", private, "-pubout", "-outform", "DER"])
        if len(public) != 44 or public[:12] != bytes.fromhex("302a300506032b6570032100"):
            raise ValueError("unexpected Ed25519 public key format")
        signature = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", private, "-in", payload])
    with (directory / "issuer.pub").open("xb") as key:
        key.write(public[12:])
    with (directory / "approval.json").open("x", encoding="utf-8") as record:
        json.dump({"binding": binding, "grant": {**grant, "signature": signature.hex()}}, record)


if __name__ == "__main__":
    fixture(Path(sys.argv[1]))
