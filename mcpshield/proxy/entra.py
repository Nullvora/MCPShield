# SPDX-License-Identifier: Apache-2.0
"""Single-tenant delegated v2 access tokens for a trusted API host."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from uuid import UUID

from mcpshield.proxy.authorization import Binding, Grant
from mcpshield.proxy.identity import _unique
from mcpshield.proxy.policy import argument_digest


def _guid(value: str) -> bool:
    return type(value) is str and str(UUID(value)) == value and UUID(value).int != 0


@dataclass(frozen=True)
class EntraSession:
    tenant: str
    audience: str
    client: str
    scope: str
    keys: Path
    access_token: str = field(repr=False)

    def __post_init__(self) -> None:
        if not all(_guid(v) for v in (self.tenant, self.audience, self.client)):
            raise ValueError("require canonical tenant, API and client IDs")
        if not self.keys.is_absolute() or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", self.scope):
            raise ValueError("require an absolute key file and one delegated scope")
        if type(self.access_token) is not str or not 0 < len(self.access_token) <= 32768:
            raise ValueError("invalid token size")

    def _verify(self) -> tuple[str, str, int]:
        import jwt

        issuer = f"https://login.microsoftonline.com/{self.tenant}/v2.0"
        header = jwt.get_unverified_header(self.access_token)
        kid = header.get("kid")
        if header.get("alg") != "RS256" or type(kid) is not str or not kid or {"jku", "jwk", "x5u", "crit"} & header.keys():
            raise PermissionError("unsupported token header")
        # The operator curates this snapshot. Never resolve URLs from the token.
        with self.keys.open("rb") as stream:
            raw = stream.read(262145)
        if len(raw) > 262144:
            raise PermissionError("oversized key set")
        data = json.loads(raw, object_pairs_hook=_unique)
        if data["issuer"] != issuer or type(data["valid_until"]) is not int or data["valid_until"] <= time.time():
            raise PermissionError("stale or mismatched key set")
        matches = [k for k in data["keys"] if k["kid"] == kid]
        if len(matches) != 1:
            raise PermissionError("unknown or ambiguous key")
        key = matches[0]
        if (key.get("kty") != "RSA" or key.get("use") != "sig" or key.get("alg", "RS256") != "RS256"
                or key.get("issuer", issuer) != issuer or "d" in key):
            raise PermissionError("untrusted signing key")
        public = jwt.PyJWK.from_dict(key, algorithm="RS256").key
        if public.key_size < 2048:
            raise PermissionError("undersized signing key")
        claims = jwt.decode(
            self.access_token, public, algorithms=["RS256"], issuer=issuer, audience=self.audience,
            options={"strict_aud": True, "require": ["iat", "nbf", "exp", "sub", "oid", "sid", "scp"]},
        )
        if (
            claims.get("ver") != "2.0" or claims.get("tid") != self.tenant or claims.get("azp") != self.client
            or claims.get("idtyp", "user") != "user" or not _guid(claims["oid"])
            or any(type(claims[k]) is not str or not claims[k].strip() for k in ("sub", "sid", "scp"))
            or self.scope not in claims["scp"].split(" ")
            or any(type(claims[k]) is not int for k in ("iat", "nbf", "exp"))
            or not 0 < claims["iat"] <= time.time() < claims["exp"]
        ):
            raise PermissionError("invalid delegated identity")
        return (argument_digest({"tid": self.tenant, "oid": claims["oid"]}),
                claims["sid"], min(claims["exp"], data["valid_until"]))

    def authenticate(self) -> tuple[str, str]:
        principal, session, _ = self._verify()
        return principal, session

    def protect(self, lookup: Callable[[Binding], Grant | None]) -> Callable[[Binding], Grant | None]:
        def checked(binding: Binding) -> Grant | None:
            expected = (binding.principal, binding.session)
            if binding.audience != self.audience or self.authenticate() != expected:
                return None
            grant = lookup(binding)
            if grant is None:
                return None
            principal, session, deadline = self._verify()
            if (principal, session) != expected or grant.expires_at > deadline:
                return None
            return grant

        return checked
