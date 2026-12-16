# SPDX-License-Identifier: Apache-2.0
"""Explicit export of sanitized guard decisions to an Azure Monitor custom stream."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import httpx


def project(record: Mapping[str, Any]) -> dict[str, Any] | None:
    """Accept trusted AuditLog records. Never pass through caller-supplied text."""
    if record.get("event") == "grant_consumed":
        decision = "GrantConsumed"
    elif record.get("event") == "tool_call" and record.get("decision") == "block":
        decision = "Blocked"
    else:
        return None
    seq = record["seq"]
    ts = datetime.fromisoformat(record["ts"])
    if type(seq) is not int or not 0 <= seq < 2**63 or ts.tzinfo is None:
        raise ValueError("invalid audit metadata")
    return {"TimeGenerated": ts.astimezone(timezone.utc).isoformat(timespec="milliseconds"),
            "Sequence": seq, "Decision": decision}


@dataclass(frozen=True)
class SentinelExport:
    """Public Azure only. Configure from trusted infrastructure, never from a request."""

    host: str
    rule: str

    def __post_init__(self) -> None:
        if not re.fullmatch(r"(?:[a-z0-9][a-z0-9-]{0,62}\.)+ingest\.monitor\.azure\.com", self.host):
            raise ValueError("invalid ingestion host")
        if not re.fullmatch(r"dcr-[0-9a-f]{32}", self.rule):
            raise ValueError("invalid immutable DCR ID")

    def upload(self, records: Sequence[Mapping[str, Any]], get_token: Callable[[str], str]) -> int:
        """Call from a separate operator-controlled worker. Never retry a failed batch here."""
        if len(records) > 500:
            raise ValueError("split the input before export")
        rows = [row for record in records if (row := project(record)) is not None]
        if not rows:
            return 0
        token = get_token("https://monitor.azure.com/.default")
        if type(token) is not str or not token or not token.isascii() or not token.isprintable() or " " in token:
            raise ValueError("invalid ingestion credential")
        url = f"https://{self.host}/dataCollectionRules/{self.rule}/streams/Custom-MCPShield_CL?api-version=2023-01-01"
        try:
            with httpx.Client(trust_env=False, timeout=5, follow_redirects=False) as client:
                with client.stream("POST", url, headers={"Authorization": f"Bearer {token}"}, json=rows) as response:
                    if response.status_code == 204:
                        return len(rows)
        except httpx.HTTPError:
            pass
        raise RuntimeError("Azure Monitor ingestion unconfirmed")
