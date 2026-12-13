# SPDX-License-Identifier: Apache-2.0
"""Metadata-only OAuth readiness observations; not authentication tests."""
from __future__ import annotations

import json
import re
from typing import Any

MAX_METADATA_BYTES = 256 * 1024
_HTTP_FIELD_SYNTAX = r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+"
_PARAM = re.compile(r'(' + _HTTP_FIELD_SYNTAX + r')\s*=\s*(?:"((?:[^"\\\r\n]|\\[^\r\n])*)"|(' + _HTTP_FIELD_SYNTAX + r'))\s*')
_SCOPE = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+")
_MISSING = object()


def bearer_parameters(header: Any) -> dict[str, str] | None:
    """Conservatively parse one unambiguous Bearer challenge, not a challenge list."""
    if not isinstance(header, str) or len(header) > 16384 or "\r" in header or "\n" in header:
        return None
    prefix = re.match(r"^\s*Bearer(?:[ \t]+|$)", header, re.I)
    if not prefix:
        return None
    remaining = header[prefix.end():].strip()
    params: dict[str, str] = {}
    while remaining:
        match = _PARAM.match(remaining)
        if not match:
            return None
        key = match[1].lower()
        if key in params:
            return None
        params[key] = re.sub(r"\\(.)", r"\1", match[2]) if match[2] is not None else match[3]
        remaining = remaining[match.end():]
        if not remaining:
            break
        if not remaining.startswith(","):
            return None
        remaining = remaining[1:].strip()
        if not remaining:
            return None
    return params


def _scope_list(value: Any) -> tuple[str, int]:
    if value is _MISSING:
        return "not_advertised", 0
    if not isinstance(value, list) or any(not isinstance(x, str) or not _SCOPE.fullmatch(x) for x in value):
        return "malformed", 0
    return ("advertised" if value else "empty"), len(set(value))


def _flag(value: Any) -> str:
    if value is _MISSING:
        return "not_advertised"
    if type(value) is not bool:
        return "malformed"
    return "advertised" if value else "explicitly_false"


def _binding(value: Any, expected: str) -> str:
    if value is _MISSING:
        return "not_advertised"
    if not isinstance(value, str) or not value:
        return "malformed"
    return "exact_match" if value == expected else "different_value"


def resource_readiness(endpoint: str, header: Any, metadata: dict[str, Any] | None) -> dict[str, Any]:
    params = bearer_parameters(header)
    challenge = "indeterminate"
    count = 0
    if params is not None:
        raw = params.get("scope")
        if raw is None:
            challenge = "not_advertised"
        else:
            parts = raw.split(" ")
            if raw and all(_SCOPE.fullmatch(x) for x in parts):
                challenge, count = "advertised", len(set(parts))
            else:
                challenge = "malformed"
    result: dict[str, Any] = {"challenge_scope": challenge, "challenge_scope_count": count,
                              "resource_metadata": "observed" if metadata is not None else "indeterminate"}
    if metadata is not None:
        result["resource_binding"] = _binding(metadata.get("resource", _MISSING), endpoint)
        result["resource_scopes"], result["resource_scope_count"] = _scope_list(metadata.get("scopes_supported", _MISSING))
    return result


def issuer_readiness(issuer: str, metadata: dict[str, Any] | None) -> dict[str, Any]:
    result: dict[str, Any] = {"metadata": "observed" if metadata is not None else "indeterminate"}
    if metadata is None:
        return result
    result["issuer_binding"] = _binding(metadata.get("issuer", _MISSING), issuer)
    result["cimd"] = _flag(metadata.get("client_id_metadata_document_supported", _MISSING))
    result["response_iss"] = _flag(metadata.get("authorization_response_iss_parameter_supported", _MISSING))
    result["scopes"], result["scope_count"] = _scope_list(metadata.get("scopes_supported", _MISSING))
    methods = metadata.get("code_challenge_methods_supported", _MISSING)
    if methods is _MISSING:
        result["pkce_s256"] = "not_advertised"
    elif not isinstance(methods, list) or any(not isinstance(x, str) for x in methods):
        result["pkce_s256"] = "malformed"
    else:
        result["pkce_s256"] = "advertised" if "S256" in methods else "not_advertised"
    registration = metadata.get("registration_endpoint", _MISSING)
    result["registration_endpoint"] = ("not_advertised" if registration is _MISSING else
                                        "advertised" if isinstance(registration, str) and registration else "malformed")
    return result


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate metadata key")
        out[key] = value
    return out


def fetch_metadata(client: Any, url: str, headers: dict[str, str]) -> dict[str, Any] | None:
    """Bound decoded response bytes; refuse redirects and ambiguous JSON."""
    try:
        with client.stream("GET", url, headers=headers, follow_redirects=False) as response:
            if response.status_code != 200:
                return None
            data = bytearray()
            for chunk in response.iter_bytes(chunk_size=8192):
                if len(data) + len(chunk) > MAX_METADATA_BYTES:
                    return None
                data.extend(chunk)
        obj = json.loads(data, object_pairs_hook=_unique)
        if not isinstance(obj, dict):
            return None
        json.dumps(obj, allow_nan=False)
        return obj
    except Exception:  # noqa: BLE001 - untrusted remote documents are indeterminate
        return None
