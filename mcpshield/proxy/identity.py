# SPDX-License-Identifier: Apache-2.0
"""Online Keycloak session binding for embedded hosts. Never read credentials from MCP."""

from __future__ import annotations

import json
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from mcpshield.proxy.authorization import Binding, Grant
from mcpshield.proxy.policy import argument_digest


def _unique(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("duplicate introspection field")
    return result


@dataclass(frozen=True)
class KeycloakSession:
    issuer: str
    client_id: str
    audience: str
    client_secret: str = field(repr=False)
    access_token: str = field(repr=False)
    ca_file: Path

    def __post_init__(self) -> None:
        endpoint = urlsplit(self.issuer)
        if (
            endpoint.scheme != "https"
            or not endpoint.hostname
            or endpoint.username is not None
            or endpoint.query
            or endpoint.fragment
            or self.issuer.endswith("/")
            or not self.ca_file.is_absolute()
        ):
            raise ValueError("require a fixed HTTPS issuer and absolute CA path")
        if not all(type(v) is str and v.strip() for v in (self.client_id, self.audience, self.client_secret, self.access_token)):
            raise ValueError("missing identity credentials")

    def _claims(self, data: dict[str, Any]) -> tuple[str, str]:
        audience = data.get("aud")
        if type(audience) is str:
            audience = [audience]
        now = time.time()
        if (
            data.get("active") is not True
            or data.get("iss") != self.issuer
            or data.get("client_id") != self.client_id
            or data.get("azp") != self.client_id
            or data.get("typ") != "Bearer"
            or not isinstance(audience, list)
            or any(type(a) is not str for a in audience)
            or self.audience not in audience
            or any(type(data.get(k)) is not str or not data[k].strip() for k in ("sub", "sid"))
            or type(data.get("exp")) is not int
            or type(data.get("iat")) is not int
            or type(data.get("nbf", 0)) is not int
            or data.get("nbf", 0) > now
            or not 0 < data["iat"] <= now < data["exp"]
        ):
            raise PermissionError("inactive or mismatched identity")
        return argument_digest({"iss": self.issuer, "sub": data["sub"]}), data["sid"]

    def authenticate(self) -> tuple[str, str]:
        context = ssl.create_default_context(cafile=str(self.ca_file))
        with httpx.Client(verify=context, trust_env=False, follow_redirects=False, timeout=2) as client:
            with client.stream(
                "POST",
                self.issuer + "/protocol/openid-connect/token/introspect",
                auth=(self.client_id, self.client_secret),
                data={"token": self.access_token},
                headers={"Accept-Encoding": "identity"},
            ) as response:
                if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
                    raise PermissionError("introspection failed")
                raw = bytearray()
                for chunk in response.iter_raw():
                    if len(raw) + len(chunk) > 65536:
                        raise ValueError("oversized introspection response")
                    raw.extend(chunk)
        data = json.loads(raw, object_pairs_hook=_unique)
        if not isinstance(data, dict):
            raise ValueError("invalid introspection response")
        return self._claims(data)

    def protect(self, lookup: Callable[[Binding], Grant | None]) -> Callable[[Binding], Grant | None]:
        def checked(binding: Binding) -> Grant | None:
            expected = (binding.principal, binding.session)
            if binding.audience != self.audience or self.authenticate() != expected:
                return None
            grant = lookup(binding)
            if grant is None or self.authenticate() != expected:
                return None
            return grant

        return checked
