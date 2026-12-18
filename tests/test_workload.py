# SPDX-License-Identifier: Apache-2.0
"""Real mutual TLS sockets with ephemeral lab certificates and a synthetic AS."""
import base64
import hashlib
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from authorization_lab import dispatch, guard
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_data_governance import contract, rule
from test_delegation import ARGS, TOOL
from test_runstate import bound_delegation, provision, reopen

from mcpshield.proxy.workload import WorkloadSession, exchange_form, workload_profile

ACTOR = "spiffe://example.test/guard/worker"
ISSUER = "https://issuer.example.invalid"


def issue(name, parent=None, uris=()):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    ca = parent is None
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject if ca else parent[0].subject)
               .serial_number(x509.random_serial_number()).public_key(key.public_key())
               .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
               .add_extension(x509.KeyUsage(True, False, False, False, False, ca, ca, False, False), critical=True))
    if not ca:
        names = [x509.UniformResourceIdentifier(u) for u in uris] if uris else [x509.DNSName("localhost")]
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    return builder.sign(key if ca else parent[1], hashes.SHA256()), key


@pytest.fixture
def connection(tmp_path, request):
    ca = issue("lab CA")
    cert, key = issue("worker", ca, getattr(request, "param", [ACTOR]))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    for ctx, (crt, private), filename in ((server, issue("localhost", ca), "server"), (client, (cert, key), "worker")):
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_verify_locations(cadata=ca[0].public_bytes(serialization.Encoding.PEM).decode())
        path = tmp_path / filename
        path.write_bytes(crt.public_bytes(serialization.Encoding.PEM) + private.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        ctx.load_cert_chain(str(path))
        path.unlink()
    left, right = socket.socketpair()
    with left, right:
        left.settimeout(5)
        right.settimeout(5)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(server.wrap_socket, left, server_side=True)
            with client.wrap_socket(right, server_hostname="localhost") as sender, future.result(timeout=8) as peer:
                sender.sendall(b"lab")
                assert peer.recv(3) == b"lab"
                yield peer, cert, client


def setup_lab(tmp_path, connection):
    peer, cert, _ = connection
    data = contract()
    data["tools"].append(rule("lab", TOOL))
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes_raw()
    profile = workload_profile(ISSUER, public, "payments")
    run = provision(tmp_path, data, profile)
    auth, *_ = bound_delegation(tmp_path, run, ACTOR)
    now = int(time.time())
    thumb = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).digest()
    claims = {"iss": ISSUER, "sub": auth.principal, "aud": auth.audience, "act": {"sub": ACTOR, "act": {"sub": "history"}},
              "sid": auth.session, "scope": "mcpshield.invoke", "run": run.binding.digest, "iat": now, "nbf": now,
              "exp": now + 60, "cnf": {"x5t#S256": base64.urlsafe_b64encode(thumb).rstrip(b"=").decode()}}

    def session(**changes):
        token = jwt.encode({**claims, **changes}, key, algorithm="EdDSA", headers={"typ": "at+jwt"})
        return WorkloadSession(peer, token, ISSUER, public, ACTOR)

    return reopen(run, data), auth, session


def test_bound_tls_dispatch_and_downgrade(tmp_path, connection):
    gov, auth, session = setup_lab(tmp_path, connection)
    with pytest.raises(ValueError):
        guard(auth, live=TOOL, reviewed=TOOL, governance=gov)
    with pytest.raises(PermissionError):
        replace(session(), public_key=b"x"*32).verify(gov.ledger.binding, auth)
    g = guard(auth, live=TOOL, reviewed=TOOL, governance=gov, workload=session())
    assert dispatch(g, ARGS)
    assert not dispatch(g, ARGS, rid=3)
    assert not dispatch(g, {}, rid=4, name="read_note")
    assert g.workload.token not in repr(g.workload)


@pytest.mark.parametrize("connection", [[ACTOR, ACTOR], ["spiffe://example.test/other"], []], indirect=True)
def test_wrong_or_ambiguous_workload(tmp_path, connection):
    gov, auth, session = setup_lab(tmp_path, connection)
    with pytest.raises(PermissionError):
        session().verify(gov.ledger.binding, auth)


def test_claim_binding(tmp_path, connection):
    gov, auth, session = setup_lab(tmp_path, connection)
    for bad in ({"run": "bad"}, {"act": {"sub": "other", "act": {"sub": ACTOR}}}, {"scope": "other"},
                {"sid": "other"}, {"sub": "other"}, {"aud": "other"}, {"iss": "https://other.invalid"},
                {"cnf": {"x5t#S256": "other"}}, {"exp": 0}, {"exp": int(time.time())+400}):
        with pytest.raises((PermissionError, jwt.PyJWTError)):
            session(**bad).verify(gov.ledger.binding, auth)
    assert gov.ledger.snapshot().revision == 0


def test_outbound_exchange_form():
    fields = exchange_form("synthetic", "payments")
    assert fields["subject_token_type"] == fields["requested_token_type"] == "urn:ietf:params:oauth:token-type:access_token"
    assert fields["grant_type"] == "urn:ietf:params:oauth:grant-type:token-exchange"
    assert fields["audience"] == "payments" and fields["scope"] == "mcpshield.invoke"
    with pytest.raises(ValueError):
        exchange_form("", "payments")


@pytest.mark.parametrize("case", ["allow", "redirect", "extra_scope", "duplicate", "oversize", "refresh", "expired"])
def test_real_tls_exchange_and_resource_verification(tmp_path, connection, case):
    import json
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from urllib.parse import parse_qs
    from mcpshield.proxy.workload import exchange_access_token

    gov, auth, session = setup_lab(tmp_path, connection)
    profile = session()
    peer, _, _ = connection
    expected = exchange_form("synthetic-subject", "payments")
    response = {"token_type": "Bearer", "issued_token_type": expected["requested_token_type"],
                "scope": expected["scope"], "expires_in": 60, "access_token": profile.token}
    if case == "extra_scope":
        response["scope"] += " admin"
    if case == "refresh":
        response["refresh_token"] = "unexpected"
    if case == "expired":
        response["expires_in"] = 0
    body = json.dumps(response).encode()
    if case == "duplicate":
        body = b'{"access_token":"unexpected",' + body[1:]
    if case == "oversize":
        body += b" " * 33000
    observed = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            data = self.rfile.read(int(self.headers["Content-Length"])).decode()
            observed.append((self.path, parse_qs(data), self.connection.getpeercert(binary_form=True)))
            self.send_response(302 if case == "redirect" else 200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.timeout = 5
        server.socket = peer.context.wrap_socket(server.socket, server_side=True)
        url = f"https://localhost:{server.server_port}/exchange"
        with ThreadPoolExecutor(max_workers=1) as pool:
            task = pool.submit(server.handle_request)
            if case == "allow":
                token = exchange_access_token(url, "synthetic-subject", "payments", connection[2])
                verified = replace(profile, token=token)
                g = guard(auth, live=TOOL, reviewed=TOOL, governance=gov, workload=verified)
                assert dispatch(g, ARGS)
                assert not dispatch(g, ARGS, rid=3)
                assert gov.ledger.snapshot().revision == 1
            else:
                with pytest.raises((PermissionError, ValueError)):
                    exchange_access_token(url, "synthetic-subject", "payments", connection[2])
            task.result(timeout=10)
    assert observed == [("/exchange", {k: [v] for k, v in expected.items()}, peer.getpeercert(binary_form=True))]
