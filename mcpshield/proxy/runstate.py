# SPDX-License-Identifier: Apache-2.0
"""Signed run bindings and authenticated, single-host SQLite exposure state."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import time
from collections.abc import Callable
from contextlib import closing
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


@dataclass(frozen=True)
class RunBinding:
    """Issuer-reviewed context. ledger_id must be independently generated for each new run."""
    ledger_id: str
    principal: str
    root_session: str
    origin_actor: str
    contract_digest: str
    issued_at: int
    expires_at: int
    workload_profile: str | None = None
    quarantine_on_violation: bool = False

    def signing_bytes(self) -> bytes:
        if (not all(type(v) is str and v.strip() and len(v) <= 1024 for v in
                    (self.principal, self.root_session, self.origin_actor, self.contract_digest, self.ledger_id))
                or not re.fullmatch("[0-9a-f]{32}", self.ledger_id)
                or not re.fullmatch("sha256:[0-9a-f]{64}", self.contract_digest)
                or self.workload_profile is not None and (type(self.workload_profile) is not str
                    or not re.fullmatch("sha256:[0-9a-f]{64}", self.workload_profile))
                or type(self.quarantine_on_violation) is not bool
                or type(self.issued_at) is not int or type(self.expires_at) is not int
                or not 0 <= self.issued_at < self.expires_at <= 2**53 - 1):
            raise ValueError("invalid run binding")
        return b"Nullvora/MCPShield/run/v1\x00" + _canonical(asdict(self))

    @property
    def digest(self) -> str:
        return "sha256:" + hashlib.sha256(self.signing_bytes()).hexdigest()


@dataclass(frozen=True)
class RunSnapshot:
    revision: int
    last_seen: int
    status: str
    exposure: frozenset[str]


@dataclass(frozen=True)
class RunLedger:
    """One private, pre-provisioned file per root run. No implicit recreation."""
    path: Path
    binding: RunBinding
    public_key: bytes
    signature: bytes = field(repr=False)
    mac_key: bytes = field(repr=False)

    def __post_init__(self) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        if (not self.path.is_absolute() or type(self.binding) is not RunBinding
                or type(self.mac_key) is not bytes or len(self.mac_key) != 32
                or type(self.public_key) is not bytes or type(self.signature) is not bytes):
            raise ValueError("invalid run configuration")
        Ed25519PublicKey.from_public_bytes(self.public_key).verify(self.signature, self.binding.signing_bytes())

    def _seal(self, state: RunSnapshot) -> tuple[bytes, bytes]:
        payload = _canonical([self.binding.digest, state.revision, state.last_seen, state.status, sorted(state.exposure)])
        return payload, hmac.digest(self.mac_key, b"mcpshield-run-state-v1\x00" + payload, "sha256")

    def _load(self, db: sqlite3.Connection) -> RunSnapshot:
        rows = db.execute("SELECT body,mac FROM run_state LIMIT 2").fetchall()
        if len(rows) != 1:
            raise ValueError("run state missing or ambiguous")
        payload, tag = rows[0]
        if type(payload) is not bytes or len(payload) > 65536 or type(tag) is not bytes:
            raise ValueError("bad run state")
        if not hmac.compare_digest(tag, hmac.digest(self.mac_key, b"mcpshield-run-state-v1\x00" + payload, "sha256")):
            raise ValueError("unauthenticated run state")
        digest, revision, last_seen, status, domains = json.loads(payload)
        if (digest != self.binding.digest or type(revision) is not int or revision < 0 or type(last_seen) is not int
                or status not in ("active", "quarantined", "revoked") or type(domains) is not list):
            raise ValueError("run state mismatch")
        return RunSnapshot(revision, last_seen, status, frozenset(domains))

    def _connect(self) -> sqlite3.Connection:
        if self.path.is_symlink() or not self.path.is_file():
            raise ValueError("unavailable run ledger")
        db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=0.5, isolation_level=None)
        try:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            return db
        except sqlite3.Error:
            db.close()
            raise

    def provision(self) -> None:
        """Privileged setup for a fresh binding only. Keep incomplete files for operator review."""
        now = int(time.time())
        if not self.binding.issued_at <= now < self.binding.expires_at:
            raise ValueError("run outside validity")
        os.close(os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        with closing(self._connect()) as db:
            db.execute("CREATE TABLE run_state (id INTEGER PRIMARY KEY CHECK(id=1), body BLOB NOT NULL, mac BLOB NOT NULL)")
            db.execute("INSERT INTO run_state VALUES (1,?,?)", self._seal(RunSnapshot(0, now, "active", frozenset())))
            db.commit()

    def snapshot(self) -> RunSnapshot:
        with closing(self._connect()) as db:
            return self._load(db)

    def _save(self, db: sqlite3.Connection, state: RunSnapshot) -> None:
        if db.execute("UPDATE run_state SET body=?,mac=? WHERE id=1", self._seal(state)).rowcount != 1:
            raise ValueError("run update failed")
        db.commit()

    def control(self, status: str, *, expected_revision: int) -> RunSnapshot:
        """Trusted operator API. Stale requests and any transition out of revoked fail."""
        with closing(self._connect()) as db:
            old = self._load(db)
            if (type(expected_revision) is not int or old.revision != expected_revision or
                    (old.status, status) not in {("active", "quarantined"), ("quarantined", "active"),
                                                 ("active", "revoked"), ("quarantined", "revoked")}):
                raise ValueError("stale or invalid control transition")
            now = int(time.time())
            if status == "active" and not old.last_seen <= now < self.binding.expires_at:
                raise ValueError("invalid resume time")
            updated = RunSnapshot(old.revision + 1, max(now, old.last_seen), status, old.exposure)
            self._save(db, updated)
            return updated

    def check(self, evaluate: Callable[[frozenset[str]], str | None], reads: frozenset[str], *, commit: bool) -> str | None:
        with closing(self._connect()) as db:
            old = self._load(db)
            now = int(time.time())
            if old.status != "active":
                return "contract_" + old.status
            if not max(self.binding.issued_at, old.last_seen) <= now < self.binding.expires_at:
                return "contract_invalid_time"
            reason = evaluate(old.exposure)
            if self.binding.quarantine_on_violation and reason in ("contract_domain_denied", "contract_composition_denied"):
                self._save(db, RunSnapshot(old.revision + 1, now, "quarantined", old.exposure))
            elif commit and reason is None:
                self._save(db, RunSnapshot(old.revision + 1, now, old.status, old.exposure | reads))
            return reason
