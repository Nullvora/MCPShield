# SPDX-License-Identifier: Apache-2.0
"""Detached Ed25519 grants for a trusted host embedding StdioGuard.

No signing key or authorization source is accepted from the MCP stream.
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
from collections.abc import Callable, Mapping
from contextlib import closing
from dataclasses import asdict, dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from mcpshield.proxy.policy import argument_digest
from mcpshield.proxy.postgres import PostgresLedger


@dataclass(frozen=True)
class Binding:
    principal: str
    session: str
    audience: str
    server: str
    tool: str
    definition_digest: str
    arguments_digest: str
    destination_digest: str


@dataclass(frozen=True)
class Grant:
    grant_id: str
    issued_at: int
    expires_at: int
    signature: bytes


def signing_bytes(binding: Binding, grant_id: str, issued_at: int, expires_at: int) -> bytes:
    """The external issuer must construct binding from independently approved data."""
    body = dict(asdict(binding), grant_id=grant_id, issued_at=issued_at, expires_at=expires_at)
    return b"Nullvora/MCPShield/invocation/v1\x00" + json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def provision_ledger(path: Path) -> None:
    """Run once in an operator-controlled local directory. Never reset on startup."""
    path.touch(mode=0o600, exist_ok=False)
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            BEGIN IMMEDIATE;
            CREATE TABLE spent (grant_id TEXT PRIMARY KEY NOT NULL);
            CREATE TABLE clock (last_seen INTEGER NOT NULL);
            INSERT INTO clock VALUES (0);
            COMMIT;
        """)


def _consume(path: Path, grant: Grant) -> None:
    # Refuse to recreate a deleted ledger. Acquire the writer lock before reading time.
    with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=1)) as db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        now = int(time.time())
        (last,) = db.execute("SELECT last_seen FROM clock").fetchone()
        if now < last or not grant.issued_at <= now < grant.expires_at:
            raise ValueError("outside authorization window")
        db.execute("INSERT INTO spent VALUES (?)", (grant.grant_id,))
        db.execute("UPDATE clock SET last_seen = ?", (now,))
        db.commit()


@dataclass(frozen=True)
class Authorization:
    principal: str
    session: str
    audience: str
    destinations: Mapping[str, str]
    public_key: bytes
    ledger: Path | PostgresLedger
    lookup: Callable[[Binding], Grant | None]

    def __post_init__(self) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        fields = dict(self.destinations)
        values = (self.principal, self.session, self.audience, *fields, *fields.values())
        if not fields or any(type(v) is not str or not v.strip() for v in values):
            raise ValueError("missing authorization context or destination mapping")
        if not callable(self.lookup) or type(self.public_key) is not bytes:
            raise ValueError("invalid authorization configuration")
        Ed25519PublicKey.from_public_bytes(self.public_key)
        object.__setattr__(self, "destinations", MappingProxyType(fields))
        if isinstance(self.ledger, Path):
            object.__setattr__(self, "ledger", self.ledger.absolute())
        elif type(self.ledger) is not PostgresLedger:
            raise ValueError("invalid ledger backend")

    def consume(self, server: str, name: str, definition: dict[str, Any], arguments: dict[str, Any]) -> Grant:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        field = self.destinations[name]
        destination = arguments[field]
        if type(destination) is not str or not destination.strip():
            raise ValueError("invalid destination")
        binding = Binding(
            self.principal,
            self.session,
            self.audience,
            server,
            name,
            argument_digest(definition),
            argument_digest(arguments),
            argument_digest({field: destination}),
        )
        grant = self.lookup(binding)
        if (
            type(grant) is not Grant
            or type(grant.grant_id) is not str
            or not re.fullmatch("[0-9a-f]{32}", grant.grant_id)
            or type(grant.issued_at) is not int
            or type(grant.expires_at) is not int
            or not 0 < grant.expires_at - grant.issued_at <= 300
            or type(grant.signature) is not bytes
            or len(grant.signature) != 64
        ):
            raise ValueError("missing or malformed grant")
        Ed25519PublicKey.from_public_bytes(self.public_key).verify(
            grant.signature, signing_bytes(binding, grant.grant_id, grant.issued_at, grant.expires_at)
        )
        if isinstance(self.ledger, PostgresLedger):
            self.ledger.consume(grant.grant_id, grant.issued_at, grant.expires_at)
        else:
            _consume(self.ledger, grant)
        return grant
