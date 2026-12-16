# SPDX-License-Identifier: Apache-2.0
"""Experimental, issuer-signed delegation for an embedded trusted host.

No chain, authenticated context, or revocation authority is read from MCP messages.
The ledger commit authorizes an attempt, not delivery or an irreversible effect.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
from collections.abc import Callable, Mapping
from contextlib import closing
from dataclasses import asdict, dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any
from uuid import UUID, uuid4

from mcpshield.proxy.authorization import Grant
from mcpshield.proxy.policy import argument_digest
from mcpshield.proxy.postgres import PostgresLedger

MAX_CHAIN = 8
MAX_UNITS = 2**53 - 1
MAX_LIFETIME = 300


def _id(value: Any) -> bool:
    return type(value) is str and re.fullmatch(r"[0-9a-f]{32}", value) is not None


def _digest(value: Any) -> bool:
    return type(value) is str and re.fullmatch(r"sha256:[0-9a-f]{64}", value) is not None


def _text(value: Any) -> bool:
    return type(value) is str and 0 < len(value) <= 1024 and bool(value.strip())


def _units(value: Any) -> bool:
    return type(value) is int and 0 < value <= MAX_UNITS


@dataclass(frozen=True)
class AmountScope:
    destination: str
    units: str
    operation: str

    def __post_init__(self) -> None:
        if not all(_text(v) for v in (self.destination, self.units, self.operation)) or len({self.destination, self.units, self.operation}) != 3:
            raise ValueError("invalid scoped argument fields")


@dataclass(frozen=True)
class DelegatedRequest:
    principal: str
    origin_actor: str
    origin_session: str
    actor: str
    session: str
    scope_digest: str
    arguments_digest: str
    units: int


@dataclass(frozen=True)
class Certificate:
    grant_id: str
    parent_id: str
    parent_digest: str
    principal: str
    delegator: str
    subject: str
    session: str
    scope_digest: str
    limit: int
    issued_at: int
    expires_at: int
    may_delegate: bool
    arguments_digest: str
    signature: bytes = field(repr=False)


def certificate_bytes(cert: Certificate) -> bytes:
    body = asdict(cert)
    del body["signature"]
    return b"Nullvora/MCPShield/delegation/v1\x00" + json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def certificate_digest(cert: Certificate) -> str:
    return "sha256:" + hashlib.sha256(certificate_bytes(cert) + cert.signature).hexdigest()


def request_for(principal: str, origin_actor: str, origin_session: str, actor: str, session: str,
                audience: str, server: str, name: str,
                definition: dict[str, Any], arguments: dict[str, Any], fields: AmountScope, *, run_digest: str | None = None) -> DelegatedRequest:
    if not all(_text(v) for v in (principal, origin_actor, origin_session, actor, session, audience, server, name)):
        raise ValueError("missing trusted context")
    if type(arguments) is not dict or not _text(arguments.get(fields.destination)):
        raise ValueError("invalid destination")
    units = arguments.get(fields.units)
    if type(units) is not int or not _units(units) or not _id(arguments.get(fields.operation)):
        raise ValueError("invalid units or operation identifier")
    fixed = {k: v for k, v in arguments.items() if k not in (fields.units, fields.operation)}
    scope = argument_digest({"audience": audience, "server": server, "tool": name,
                             "definition_digest": argument_digest(definition), "fields": asdict(fields), "fixed": fixed})
    if run_digest is not None:
        if not _digest(run_digest):
            raise ValueError("invalid governance run binding")
        scope = argument_digest({"scope_v1": scope, "governance_run_v1": run_digest})
    return DelegatedRequest(principal, origin_actor, origin_session, actor, session, scope, argument_digest(arguments), units)


def verify_chain(chain: tuple[Certificate, ...], request: DelegatedRequest, public_key: bytes) -> tuple[Certificate, ...]:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if type(chain) is not tuple or not 2 <= len(chain) <= MAX_CHAIN:
        raise ValueError("invalid delegation depth")
    key = Ed25519PublicKey.from_public_bytes(public_key)
    seen: set[str] = set()
    actors = {request.principal}
    for index, cert in enumerate(chain):
        if (type(cert) is not Certificate or not _id(cert.grant_id) or cert.grant_id in seen
                or not all(_text(v) for v in (cert.principal, cert.delegator, cert.subject, cert.session))
                or cert.subject in actors or cert.principal != request.principal or cert.scope_digest != request.scope_digest
                or not _digest(cert.scope_digest) or not _units(cert.limit)
                or type(cert.issued_at) is not int or type(cert.expires_at) is not int
                or not 0 <= cert.issued_at < cert.expires_at <= 2**53 - 1
                or cert.expires_at - cert.issued_at > MAX_LIFETIME
                or type(cert.may_delegate) is not bool or type(cert.signature) is not bytes or len(cert.signature) != 64):
            raise ValueError("invalid delegation certificate")
        seen.add(cert.grant_id)
        actors.add(cert.subject)
        if index == 0:
            if ((cert.parent_id, cert.parent_digest, cert.delegator) != ("", "", request.principal)
                    or (cert.subject, cert.session) != (request.origin_actor, request.origin_session)):
                raise ValueError("invalid root")
        else:
            parent = chain[index - 1]
            if (not parent.may_delegate or cert.parent_id != parent.grant_id
                    or cert.parent_digest != certificate_digest(parent) or cert.delegator != parent.subject
                    or cert.limit > parent.limit or cert.issued_at < parent.issued_at or cert.expires_at > parent.expires_at):
                raise ValueError("delegation expansion or parent mismatch")
        if index < len(chain) - 1:
            if not cert.may_delegate or cert.arguments_digest != "":
                raise ValueError("ancestor must be delegation-only")
        elif (cert.may_delegate or cert.subject != request.actor or cert.session != request.session
                or cert.arguments_digest != request.arguments_digest or not _digest(cert.arguments_digest)
                or cert.limit != request.units):
            raise ValueError("leaf does not authorize this exact invocation")
        key.verify(cert.signature, certificate_bytes(cert))
    return chain


def _rows(chain: tuple[Certificate, ...]) -> list[dict[str, Any]]:
    return [{"id": c.grant_id, "digest": certificate_digest(c), "issued": c.issued_at,
             "expires": c.expires_at, "limit": c.limit} for c in chain]


def provision_delegation_ledger(path: Path) -> UUID:
    """Explicit, once-only provisioning in a trusted private local directory."""
    path.touch(mode=0o600, exist_ok=False)
    uid = uuid4()
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE clock (singleton INTEGER PRIMARY KEY CHECK(singleton=1), ledger_id TEXT NOT NULL, last_seen INTEGER NOT NULL);
            CREATE TABLE used (id TEXT PRIMARY KEY, digest TEXT NOT NULL, units INTEGER NOT NULL);
            CREATE TABLE revoked (id TEXT PRIMARY KEY);
        """)
        db.execute("INSERT INTO clock VALUES (1, ?, 0)", (uid.hex,))
        db.commit()
    return uid


@dataclass(frozen=True)
class SQLiteDelegationLedger:
    path: Path
    ledger_id: UUID

    def __post_init__(self) -> None:
        if type(self.ledger_id) is not UUID:
            raise ValueError("invalid delegation ledger identifier")
        object.__setattr__(self, "path", self.path.absolute())

    def _open(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=1)

    def _lock(self, db: sqlite3.Connection) -> int:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT last_seen FROM clock WHERE singleton=1 AND ledger_id=?", (self.ledger_id.hex,)).fetchone()
        now = int(time.time())
        if row is None or now < row[0]:
            raise ValueError("ledger identity or time invalid")
        return now

    def revoke(self, grant_id: str) -> None:
        """Trusted operator only; tombstones also cover not-yet-consumed ancestors."""
        if not _id(grant_id):
            raise ValueError("invalid revocation id")
        with closing(self._open()) as db:
            now = self._lock(db)
            db.execute("INSERT OR IGNORE INTO revoked VALUES (?)", (grant_id,))
            db.execute("UPDATE clock SET last_seen=? WHERE singleton=1", (now,))
            db.commit()

    def consume(self, chain: tuple[Certificate, ...], units: int) -> None:
        with closing(self._open()) as db:
            now = self._lock(db)
            rows = _rows(chain)
            for i, row in enumerate(rows):
                if not row["issued"] <= now < row["expires"] or db.execute("SELECT 1 FROM revoked WHERE id=?", (row["id"],)).fetchone():
                    raise ValueError("revoked or expired ancestor")
                used = db.execute("SELECT digest, units FROM used WHERE id=?", (row["id"],)).fetchone()
                previous = used[1] if used else 0
                if ((used and used[0] != row["digest"]) or (i == len(rows)-1 and used is not None)
                        or previous > row["limit"] - units):
                    raise ValueError("replay, conflicting certificate or exhausted budget")
            for row in rows:
                db.execute("INSERT INTO used VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET units=used.units+excluded.units",
                           (row["id"], row["digest"], units))
            db.execute("UPDATE clock SET last_seen=? WHERE singleton=1", (now,))
            db.commit()


@dataclass(frozen=True)
class PostgresDelegationLedger:
    """Reuse the v1 TLS configuration checks; pin the separately provisioned v2 UUID."""
    config: PostgresLedger

    def __post_init__(self) -> None:
        if type(self.config) is not PostgresLedger:
            raise ValueError("invalid delegation ledger configuration")

    def consume(self, chain: tuple[Certificate, ...], units: int) -> None:
        import psycopg
        from psycopg.types.json import Jsonb

        with psycopg.connect(self.config.conninfo, connect_timeout=3, gssencmode="disable",
                             options="-c search_path=pg_catalog -c statement_timeout=3000 -c lock_timeout=1000 -c idle_in_transaction_session_timeout=5000") as db:
            db.execute("SET LOCAL synchronous_commit=on")
            row = db.execute("SELECT mcpshield_delegate.consume_v1(%s,%s,%s::bigint)",
                             (self.config.ledger_id, Jsonb(_rows(chain)), units)).fetchone()
            if row != (True,):
                raise ValueError("delegation unavailable")
        # A disconnect or ambiguous commit propagates and must not cause dispatch or retry.


@dataclass(frozen=True)
class DelegatedAuthorization:
    principal: str
    origin_actor: str
    origin_session: str
    actor: str
    session: str
    audience: str
    scopes: Mapping[str, AmountScope]
    public_key: bytes
    ledger: SQLiteDelegationLedger | PostgresDelegationLedger
    lookup: Callable[[DelegatedRequest], tuple[Certificate, ...] | None]
    run_digest: str | None = None
    destinations: Mapping[str, str] = field(init=False)

    def __post_init__(self) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        if self.run_digest is not None and not _digest(self.run_digest):
            raise ValueError("invalid run digest")
        scopes = dict(self.scopes)
        if (not scopes or not all(_text(v) for v in (self.principal, self.origin_actor, self.origin_session, self.actor, self.session, self.audience, *scopes))
                or any(type(v) is not AmountScope for v in scopes.values()) or not callable(self.lookup)
                or type(self.public_key) is not bytes or type(self.ledger) not in (SQLiteDelegationLedger, PostgresDelegationLedger)):
            raise ValueError("invalid delegated authorization configuration")
        Ed25519PublicKey.from_public_bytes(self.public_key)
        object.__setattr__(self, "scopes", MappingProxyType(scopes))
        object.__setattr__(self, "destinations", MappingProxyType({k: v.destination for k, v in scopes.items()}))

    def consume(self, server: str, name: str, definition: dict[str, Any], arguments: dict[str, Any]) -> Grant:
        request = request_for(self.principal, self.origin_actor, self.origin_session, self.actor, self.session,
                              self.audience, server, name, definition, arguments, self.scopes[name], run_digest=self.run_digest)
        chain = self.lookup(request)
        if chain is None:
            raise ValueError("missing delegation")
        chain = verify_chain(chain, request, self.public_key)
        self.ledger.consume(chain, request.units)
        leaf = chain[-1]
        return Grant(leaf.grant_id, leaf.issued_at, leaf.expires_at, leaf.signature)
