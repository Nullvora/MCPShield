# SPDX-License-Identifier: Apache-2.0
"""Loopback reference decision service. No signer, shell commands or MCPShield imports."""

import argparse
import json
import socket
import ssl
import time
from pathlib import Path

import cedarpy

FIELDS = {"principal", "session", "audience", "server", "tool", "definition_digest", "arguments_digest", "destination_digest"}


def unique(items):
    data = dict(items)
    if len(data) != len(items):
        raise ValueError("duplicate key")
    return data


def decide(raw, policy, approval):
    if not raw or len(raw) > 8192:
        return b"deny"
    binding = json.loads(raw.decode(), object_pairs_hook=unique)
    if not isinstance(binding, dict) or set(binding) != FIELDS or any(type(v) is not str or not v.strip() for v in binding.values()):
        return b"deny"
    # Read both operator inputs anew for every decision, including revocations.
    record = json.loads(approval.read_text(encoding="utf-8"), object_pairs_hook=unique)
    if binding != record["binding"]:
        return b"deny"
    grant = record["grant"]
    if not grant["issued_at"] <= time.time() < grant["expires_at"]:
        return b"deny"
    request = {
        "principal": {"type": "User", "id": binding["principal"]},
        "action": {"type": "Action", "id": binding["tool"]},
        "resource": {"type": "Server", "id": binding["server"]},
        "context": {k: v for k, v in binding.items() if k not in {"principal", "tool", "server"}},
    }
    result = cedarpy.is_authorized(request, policy.read_text(encoding="utf-8"), [])
    if not result.allowed or result.diagnostics.errors:
        return b"deny"
    response = json.dumps(grant).encode()
    return response if len(response) <= 1024 else b"deny"


def serve(port, credentials, policy, approval):
    pem = (credentials / "client.crt").read_text(encoding="ascii")
    pinned = ssl.PEM_cert_to_DER_cert(pem)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cadata=pem)
    context.load_cert_chain(credentials / "server.crt", credentials / "server.key", password=b"")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", port))
        listener.listen(8)
        print(listener.getsockname()[1], flush=True)
        while True:
            conn, _ = listener.accept()
            with conn:
                try:
                    conn.settimeout(1)
                    with context.wrap_socket(conn, server_side=True) as peer:
                        if peer.getpeercert(binary_form=True) != pinned:
                            continue
                        deadline = time.monotonic() + 1
                        raw = b""
                        while not raw.endswith(b"\n"):
                            peer.settimeout(max(0, deadline - time.monotonic()))
                            part = peer.recv(8193 - len(raw))
                            if not part or len(raw) + len(part) > 8192:
                                raise ValueError("invalid request")
                            raw += part
                        peer.sendall(decide(raw, policy, approval) + b"\n")
                except Exception:  # noqa: BLE001 - fail closed without printing request details
                    continue


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("port", type=int)
    parser.add_argument("credentials", type=Path)
    parser.add_argument("policy", type=Path)
    parser.add_argument("approval", type=Path)
    args = parser.parse_args()
    serve(args.port, args.credentials, args.policy, args.approval)
