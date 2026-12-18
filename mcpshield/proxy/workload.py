# SPDX-License-Identifier: Apache-2.0
"""Narrow mTLS exchanged-token profile for a trusted embedded resource host."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import ssl
import time
from dataclasses import dataclass, field
from typing import Any

from mcpshield.proxy.delegation import DelegatedAuthorization
from mcpshield.proxy.identity import _unique
from mcpshield.proxy.policy import argument_digest
from mcpshield.proxy.runstate import RunBinding

_SPIFFE = re.compile(r"spiffe://[a-z0-9][a-z0-9.-]{0,254}(?:/[A-Za-z0-9._-]+)+\Z")


def exchange_form(subject_token: str, audience: str) -> dict[str, str]:
    """Pass these fields only to the configured AS via authenticated TLS outside MCP."""
    if not all(type(v) is str and 0 < len(v) <= 32768 and v.strip() for v in (subject_token, audience)):
        raise ValueError("missing exchange parameters")
    access = "urn:ietf:params:oauth:token-type:access_token"
    return {"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange", "subject_token": subject_token,
            "subject_token_type": access, "requested_token_type": access, "audience": audience, "scope": "mcpshield.invoke"}


def _object(segment: str) -> dict[str, Any]:
    data = json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)), object_pairs_hook=_unique)
    if not isinstance(data, dict):
        raise ValueError("invalid token object")
    return data


def workload_profile(issuer: str, public_key: bytes, audience: str) -> str:
    return argument_digest({"profile": "mtls-v1", "issuer": issuer, "key": public_key.hex(), "audience": audience})


@dataclass(frozen=True)
class WorkloadSession:
    """The host owns the verified server-side connection and verifies its trust bundle."""
    peer: ssl.SSLSocket = field(repr=False)
    token: str = field(repr=False)
    issuer: str
    public_key: bytes
    expected_actor: str

    def verify(self, binding: RunBinding, auth: DelegatedAuthorization) -> int:
        import jwt
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        if (type(self.peer) is not ssl.SSLSocket or not self.peer.server_side or self.peer.context.verify_mode != ssl.CERT_REQUIRED
                or self.peer.version() not in ("TLSv1.2", "TLSv1.3") or self.peer.session_reused
                or type(self.expected_actor) is not str or not _SPIFFE.fullmatch(self.expected_actor)
                or any(x in (".", "..") for x in self.expected_actor.split("/"))
                or not self.issuer.startswith("https://") or self.expected_actor != auth.actor
                or binding.workload_profile != workload_profile(self.issuer, self.public_key, auth.audience)
                or auth.run_digest != binding.digest or auth.principal != binding.principal
                or auth.origin_actor != binding.origin_actor or auth.origin_session != binding.root_session):
            raise PermissionError("untrusted workload context")
        der = self.peer.getpeercert(binary_form=True)
        if not der:
            raise PermissionError("missing client certificate")
        cert = x509.load_der_x509_certificate(der)
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        uris = names.get_values_for_type(x509.UniformResourceIdentifier)
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if (uris != [self.expected_actor] or cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                or not usage.digital_signature or usage.key_cert_sign or usage.crl_sign):
            raise PermissionError("unexpected workload certificate")
        thumbprint = base64.urlsafe_b64encode(hashlib.sha256(der).digest()).rstrip(b"=").decode()
        if type(self.token) is not str or len(self.token) > 16384 or not re.fullmatch(r"[\w-]+\.[\w-]+\.[\w-]+", self.token, re.ASCII):
            raise PermissionError("malformed token")
        header, payload, _ = self.token.split(".")
        if _object(header) != {"alg": "EdDSA", "typ": "at+jwt"}:
            raise PermissionError("unexpected access token profile")
        _object(payload)  # reject duplicate keys before interpreting signed claims
        claims = jwt.decode(self.token, Ed25519PublicKey.from_public_bytes(self.public_key), algorithms=["EdDSA"],
                            issuer=self.issuer, audience=auth.audience, options={"strict_aud": True,
                            "require": ["iss", "aud", "sub", "iat", "nbf", "exp", "act", "cnf", "scope", "sid", "run"]})
        now = time.time()
        if (claims["sub"] != auth.principal or claims["sid"] != auth.session or claims["run"] != binding.digest
                or not isinstance(claims["act"], dict) or claims["act"].get("sub") != auth.actor
                or claims["cnf"] != {"x5t#S256": thumbprint} or claims["scope"] != "mcpshield.invoke"
                or any(type(claims[k]) is not int for k in ("iat", "nbf", "exp"))
                or not binding.issued_at <= claims["iat"] <= claims["nbf"] <= now < claims["exp"] <= binding.expires_at
                or claims["exp"] - claims["iat"] > 300
                or not cert.not_valid_before_utc.timestamp() <= now < cert.not_valid_after_utc.timestamp()):
            raise PermissionError("unbound or expired workload token")
        return min(int(claims["exp"]), int(cert.not_valid_after_utc.timestamp()))


def exchange_access_token(endpoint: str, subject_token: str, audience: str, context: ssl.SSLContext) -> str:
    """Exchange on a trusted fixed endpoint using an operator-configured client TLS context."""
    from urllib.parse import urlsplit

    import httpx

    url = urlsplit(endpoint)
    if (url.scheme != "https" or not url.hostname or url.username is not None or url.query or url.fragment
            or context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname
            or context.minimum_version < ssl.TLSVersion.TLSv1_2):
        raise ValueError("a fixed HTTPS endpoint and verified TLS are required")
    form = exchange_form(subject_token, audience)
    with httpx.Client(verify=context, follow_redirects=False, trust_env=False, timeout=3) as client:
        with client.stream("POST", endpoint, data=form, headers={"Accept-Encoding": "identity"}) as response:
            if (response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity"
                    or response.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json"):
                raise PermissionError("exchange failed")
            raw = bytearray()
            for chunk in response.iter_raw():
                if len(raw) + len(chunk) > 32768:
                    raise PermissionError("oversized exchange response")
                raw.extend(chunk)
    result = json.loads(raw, object_pairs_hook=_unique)
    if (not isinstance(result, dict) or result.get("issued_token_type") != form["requested_token_type"]
            or result.get("token_type") != "Bearer" or result.get("scope") != form["scope"]
            or type(result.get("expires_in")) is not int or not 0 < result["expires_in"] <= 300
            or type(result.get("access_token")) is not str or not 0 < len(result["access_token"]) <= 16384
            or "refresh_token" in result):
        raise PermissionError("unexpected exchange response")
    return str(result["access_token"])
