# SPDX-License-Identifier: Apache-2.0
"""Separate OpenSSL signer, Cedar decision process and MCPShield verifier."""

import json
import ssl
import platform
import selectors
import socket
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import replace
from pathlib import Path

import pytest
from authorization_lab import APPROVED, BINDING, WRITE, dispatch, guard, line

from mcpshield.proxy.authorization import Authorization, provision_ledger
from mcpshield.proxy.provider import TLSGrantLookup

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux OpenSSL lab")
KIT = Path(__file__).resolve().parents[1] / "examples" / "cedar"


@pytest.fixture
def directory():
    with tempfile.TemporaryDirectory() as tmp:
        yield Path(tmp)


@pytest.fixture
def certs(directory):
    for name, usage in [("server", "serverAuth"), ("client", "clientAuth"), ("other", "clientAuth")]:
        subprocess.run(
            [
                "openssl",
                "req",
                "-new",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=" + name,
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                "extendedKeyUsage=" + usage,
                "-keyout",
                directory / (name + ".key"),
                "-out",
                directory / (name + ".crt"),
            ],
            check=True,
            timeout=10,
            stderr=subprocess.PIPE,
        )
    return directory


def client(port, directory):
    return TLSGrantLookup(port, directory / "server.crt", directory / "client.crt", directory / "client.key")


@pytest.fixture
def service(directory, certs):
    if sys.version_info[:2] == (3, 12) and platform.machine() == "x86_64":
        __import__("cedarpy")
    else:
        pytest.importorskip("cedarpy")
    subprocess.run([sys.executable, KIT / "offline_fixture.py", directory], check=True, timeout=10)
    policy = directory / "reports.cedar"
    policy.write_bytes((KIT / "reports.cedar").read_bytes())
    ledger = directory / "ledger"
    provision_ledger(ledger)
    provider = subprocess.Popen(
        [sys.executable, KIT / "provider.py", "0", directory, policy, directory / "approval.json"],
        stdout=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
    )
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(provider.stdout, selectors.EVENT_READ)
            assert sel.select(10)
            port = int(provider.stdout.readline())
        auth = Authorization(
            "alice",
            "session-A",
            "reports",
            {"send_report": "to"},
            (directory / "issuer.pub").read_bytes(),
            ledger,
            client(port, directory),
        )
        yield auth, provider
    finally:
        provider.terminate()
        provider.wait(timeout=5)
        provider.stdout.close()


def test_real_provider_and_stdio(service, directory):
    auth, provider = service
    g = guard(auth)
    # A separate synthetic recipient counts actual stdin lines, without logging arguments.
    receiver = "import sys,json; print(json.dumps([json.loads(x)['id'] for x in sys.stdin]))"
    with subprocess.Popen([sys.executable, "-c", receiver], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        g.proc = child
        for rid, args in [(2, dict(APPROVED, to="other@example.invalid")), (3, APPROVED), (4, APPROVED)]:
            g.handle_client(line(id=rid, method="tools/call", params={"name": WRITE["name"], "arguments": args}))
        out, _ = child.communicate(timeout=5)
        assert json.loads(out) == [3]
    assert provider.poll() is None
    assert not dispatch(guard(auth))


@pytest.mark.parametrize(
    "policy",
    [
        "forbid(principal,action,resource);",
        'permit(principal == User::"other",action,resource);',
        "malformed policy",
        "permit(principal,action,resource); forbid(principal,action,resource) when { context.missing };",
    ],
)
def test_cedar_denial_and_recovery(service, directory, policy):
    auth, provider = service
    path = directory / "reports.cedar"
    original = path.read_text()
    path.write_text(original + policy if policy.startswith("forbid") else policy)
    assert not dispatch(guard(auth))
    assert provider.poll() is None
    path.write_text(original)
    assert dispatch(guard(auth))


def test_removed_approval_and_bad_signature(service, directory):
    auth, _ = service
    path = directory / "approval.json"
    record = json.loads(path.read_bytes())
    path.unlink()
    assert not dispatch(guard(auth))
    record["grant"]["signature"] = "00" * 64
    path.write_text(json.dumps(record))
    assert auth.lookup(BINDING).signature == bytes(64)
    assert not dispatch(guard(auth))


def test_wrong_provider_and_offline(service, directory):
    auth, provider = service
    assert not dispatch(guard(replace(auth, lookup=replace(auth.lookup, provider_cert=directory / "other.crt"))))
    assert auth.lookup(BINDING)
    provider.terminate()
    provider.wait(timeout=5)
    assert not dispatch(guard(auth))


def test_wrong_guard_certificate(service, directory):
    auth, _ = service
    wrong = replace(auth.lookup, client_cert=directory / "other.crt", client_key=directory / "other.key")
    assert not dispatch(guard(replace(auth, lookup=wrong)))
    assert dispatch(guard(auth))


@pytest.mark.parametrize("response", [None, b"x" * 1025, b'{"grant_id":"1","grant_id":"2"}', b"{}"])
def test_unresponsive_or_invalid_peer(certs, response):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certs / "server.crt", certs / "server.key")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()

        def stub():
            conn, _ = listener.accept()
            with context.wrap_socket(conn, server_side=True) as peer:
                peer.recv(8192)
                if response is None:
                    time.sleep(0.5)
                else:
                    peer.sendall(response + b"\n")

        worker = threading.Thread(target=stub, daemon=True)
        worker.start()
        lookup = replace(client(listener.getsockname()[1], certs), timeout=0.2 if response is None else 2)
        with pytest.raises(TimeoutError if response is None else ValueError):
            lookup(BINDING)
        worker.join(2)
        assert not worker.is_alive()


def test_live_lookup_binding_and_revocation(service, directory):
    auth, _ = service
    grant = auth.lookup(BINDING)
    assert grant and grant == auth.lookup(BINDING)
    for field in vars(BINDING):
        assert auth.lookup(replace(BINDING, **{field: "changed"})) is None
    (directory / "reports.cedar").write_text("forbid(principal,action,resource);")
    assert auth.lookup(BINDING) is None
    assert not dispatch(guard(auth))


def test_provider_race(service):
    from concurrent.futures import ThreadPoolExecutor

    auth, _ = service
    gate = threading.Barrier(4)

    def request(_):
        g = guard(auth)
        gate.wait(timeout=10)
        return dispatch(g)

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert sum(pool.map(request, range(4))) == 1
    assert not dispatch(guard(auth))
