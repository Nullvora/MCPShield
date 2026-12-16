# SPDX-License-Identifier: Apache-2.0
"""Optional spend backend. No connections or schema changes at import time."""

from __future__ import annotations

from dataclasses import dataclass, field
from uuid import UUID


@dataclass(frozen=True)
class PostgresLedger:
    """Trusted host configuration. Pin the UUID obtained during provisioning."""

    conninfo: str = field(repr=False)
    ledger_id: UUID

    def __post_init__(self) -> None:
        from psycopg.conninfo import conninfo_to_dict

        if type(self.ledger_id) is not UUID or type(self.conninfo) is not str:
            raise ValueError("invalid ledger configuration")
        params = conninfo_to_dict(self.conninfo)
        host = params.get("host", "")
        if (
            not isinstance(host, str)
            or not host
            or "," in host
            or "service" in params
            or not params.get("dbname")
            or not params.get("user")
        ):
            raise ValueError("specify a single ledger host, user and database")
        if host.startswith("/") or params.get("sslmode") != "verify-full":
            raise ValueError("ledger requires TCP and sslmode=verify-full")

    def consume(self, grant_id: str, issued: int, expires: int) -> None:
        import psycopg

        # A fresh session owns the transaction. Never reuse a caller's transaction
        # or retry after a disconnect, including ambiguous COMMIT outcomes.
        with psycopg.connect(
            self.conninfo,
            connect_timeout=3,
            gssencmode="disable",
            options="-c search_path=pg_catalog -c statement_timeout=3000 -c lock_timeout=1000 -c transaction_timeout=5000",
        ) as db:
            db.execute("SET LOCAL synchronous_commit = on")
            row = db.execute(
                "SELECT mcpshield.consume_v1(%s, %s, %s::bigint, %s::bigint)",
                (self.ledger_id, UUID(hex=grant_id), issued, expires),
            ).fetchone()
            if row != (True,):
                raise ValueError("grant unavailable")
            # Context exit commits before the guard gets a ticket.
