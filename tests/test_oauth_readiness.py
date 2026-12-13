# SPDX-License-Identifier: Apache-2.0
import json

import httpx
import pytest

from mcpshield.live.oauth_readiness import bearer_parameters, fetch_metadata, issuer_readiness, resource_readiness
from mcpshield.live.probes import _probe_oauth
from mcpshield.models import ServerInventory, ServerSpec


@pytest.mark.parametrize("header", [
    'Basic realm="x", Bearer scope="read"',
    'Bearer scope="read", scope="write"',
    'Bearer scope="read", Basic realm="x"',
    'Bearer scope="read"\r\n',
    'Bearer scope="read",',
])
def test_ambiguous_challenges_are_indeterminate(header):
    assert bearer_parameters(header) is None
    assert resource_readiness("https://example.com/mcp", header, None)["challenge_scope"] == "indeterminate"


def test_scope_and_cimd_are_metadata_observations():
    a = resource_readiness("https://example.com/mcp", 'Bearer realm="a,b", scope="read write"',
                           {"resource": "https://example.com/mcp", "scopes_supported": ["read"]})
    assert a["challenge_scope_count"] == 2
    assert a["resource_binding"] == "exact_match"
    b = issuer_readiness("https://id.example", {"issuer": "https://id.example/", "client_id_metadata_document_supported": False,
                                                "code_challenge_methods_supported": "S256"})
    assert b["issuer_binding"] == "different_value"
    assert b["cimd"] == "explicitly_false"
    assert b["pkce_s256"] == "malformed"
    assert issuer_readiness("x", None) == {"metadata": "indeterminate"}
    assert issuer_readiness("x", {})["cimd"] == "not_advertised"


@pytest.mark.parametrize("body,status", [
    (b'{"a":1,"a":2}', 200), (b'[]', 200), (b'{"a":1e999}', 200),
    (b'{"x":"' + b'a' * (256 * 1024) + b'"}', 200), (b'{}', 302),
])
def test_unusable_metadata(body, status):
    def handler(request):
        return httpx.Response(status, content=body, headers={"location": "https://other.example/"})
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert fetch_metadata(client, "https://example.com/", {}) is None


def test_probe_records_readiness_without_optional_capability_findings(monkeypatch):
    monkeypatch.setattr("mcpshield.live.probes._is_public_https", lambda *a, **k: (True, ""))
    endpoint = "https://example.com/mcp"
    issuer = "https://id.example.com"
    def handler(request):
        assert request.method == "GET"
        assert "authorization" not in request.headers
        if request.url.host == "example.com":
            return httpx.Response(200, json={"resource": endpoint, "authorization_servers": [issuer], "scopes_supported": ["read"]})
        return httpx.Response(200, json={"issuer": issuer, "code_challenge_methods_supported": ["S256"],
                                         "authorization_response_iss_parameter_supported": True})
    spec = ServerSpec(name="srv", transport="http", url=endpoint)
    inv = ServerInventory(name="srv", target=endpoint, transport="http")
    inv.http["www_authenticate"] = 'Bearer scope="read"'
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert _probe_oauth(client, spec, inv, False) == []
    assessment = inv.http["oauth_readiness"]
    assert assessment["challenge_scope_count"] == 1
    assert assessment["authorization_servers"][0]["cimd"] == "not_advertised"
    assert '"read"' not in json.dumps(assessment)
