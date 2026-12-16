# SPDX-License-Identifier: Apache-2.0
"""Detached Ed25519 signatures over exact reviewed lock bytes."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from mcpshield.drift import file_digest, write_exclusive
from mcpshield.review import _snapshot

DOMAIN = b"MCPShield/lock-provenance/v1\x00"
MAX_KEY_BYTES = 64 * 1024


def _read_bounded(path: Path, limit: int) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("signature or key exceeds permitted size")
    return data


def sign_lock(lock: Path, private_key: Path, signature: Path, expected_sha256: str) -> str:
    """Sign explicitly reviewed bytes. No key generation, automatic approval or replacement."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    raw, _ = _snapshot(lock)
    actual = file_digest(raw)
    if actual != expected_sha256:
        raise ValueError("reviewed lock digest mismatch")
    key = serialization.load_pem_private_key(_read_bounded(private_key, MAX_KEY_BYTES), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Ed25519 private key required")
    write_exclusive(signature, key.sign(DOMAIN + raw))
    return actual


def verify_signed_lock(lock: Path, signature: Path, public_key: Path) -> tuple[dict[str, Any], str]:
    """Verify and return the parsed lock from the same bytes, never reread the path."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    raw, parsed = _snapshot(lock)
    sig = _read_bounded(signature, 64)
    if len(sig) != 64:
        raise ValueError("invalid detached Ed25519 signature size")
    key = serialization.load_pem_public_key(_read_bounded(public_key, MAX_KEY_BYTES))
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Ed25519 public key required")
    try:
        key.verify(sig, DOMAIN + raw)
    except InvalidSignature as exc:
        raise ValueError("lock signature verification failed") from exc
    return parsed, file_digest(raw)
