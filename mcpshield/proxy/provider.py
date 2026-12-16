# SPDX-License-Identifier: Apache-2.0
"""Mutually authenticated loopback grant retrieval. The guard still verifies and consumes every grant."""

from __future__ import annotations

import json
import socket
import ssl
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from mcpshield.proxy.authorization import Binding, Grant


def _unique(items: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("duplicate provider response key")
    return obj


@dataclass(frozen=True)
class TLSGrantLookup:
    port: int
    provider_cert: Path
    client_cert: Path
    client_key: Path
    timeout: float = 1.0

    def __post_init__(self) -> None:
        if type(self.port) is not int or not 1 <= self.port <= 65535 or not 0 < self.timeout <= 5:
            raise ValueError("invalid provider port or timeout")
        for path in (self.provider_cert, self.client_cert, self.client_key):
            if not path.is_absolute():
                raise ValueError("use absolute TLS credential paths")

    def __call__(self, binding: Binding) -> Grant | None:
        request = json.dumps(asdict(binding), allow_nan=False).encode() + b"\n"
        if len(request) > 8192:
            raise ValueError("binding too large")
        # An isolated trust store, no system CAs, redirects, DNS or proxy settings.
        pem = self.provider_cert.read_text(encoding="ascii")
        pinned = ssl.PEM_cert_to_DER_cert(pem)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_verify_locations(cadata=pem)
        context.load_cert_chain(self.client_cert, self.client_key, password=b"")
        deadline = time.monotonic() + self.timeout
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout)
            sock.connect(("127.0.0.1", self.port))
            sock.settimeout(max(0, deadline - time.monotonic()))
            with context.wrap_socket(sock, server_hostname="127.0.0.1") as peer:
                if peer.getpeercert(binary_form=True) != pinned:
                    raise PermissionError("unexpected provider certificate")
                peer.settimeout(max(0, deadline - time.monotonic()))
                peer.sendall(request)
                raw = b""
                while not raw.endswith(b"\n"):
                    peer.settimeout(max(0, deadline - time.monotonic()))
                    part = peer.recv(1025 - len(raw))
                    if not part or len(raw) + len(part) > 1024:
                        raise ValueError("truncated or oversized provider response")
                    raw += part
        if time.monotonic() >= deadline:
            raise TimeoutError("late provider response")
        if raw == b"deny\n":
            return None
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        if not isinstance(data, dict) or set(data) != {"grant_id", "issued_at", "expires_at", "signature"}:
            raise ValueError("unexpected provider response")
        data["signature"] = bytes.fromhex(data["signature"])
        return Grant(**data)
