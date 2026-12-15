# SPDX-License-Identifier: Apache-2.0
"""Disposable Keycloak realm, loopback HTTPS, synthetic user only."""

import base64
import hashlib
from html.parser import HTMLParser
from urllib.parse import urlsplit, parse_qs
import json
import os
import secrets
import socket
import subprocess
import time
from contextlib import contextmanager

import httpx
import ssl


def certificate(root, name, purpose="serverAuth"):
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
            "extendedKeyUsage=" + purpose,
            "-keyout",
            root / (name + ".key"),
            "-out",
            root / (name + ".crt"),
        ],
        check=True,
        timeout=10,
        stderr=subprocess.PIPE,
    )


@contextmanager
def realm(home, root):
    if (home / "data").exists():
        raise ValueError("Use a fresh disposable Keycloak extraction")
    certificate(root, "keycloak")
    secret = secrets.token_urlsafe(32)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    base = f"https://127.0.0.1:{port}"
    issuer = base + "/realms/shield"
    password = secrets.token_urlsafe(32)
    data = {
        "realm": "shield",
        "enabled": True,
        "accessTokenLifespan": 300,
        "users": [
            {
                "username": "alice",
                "enabled": True,
                "emailVerified": True,
                "email": "alice@example.invalid",
                "firstName": "Alice",
                "lastName": "Lab",
                "credentials": [{"type": "password", "value": password, "temporary": False}],
            }
        ],
        "clients": [
            {
                "clientId": "report-agent",
                "secret": secret,
                "enabled": True,
                "publicClient": False,
                "fullScopeAllowed": False,
                "redirectUris": ["http://127.0.0.1:59721/callback"],
                "standardFlowEnabled": True,
                "directAccessGrantsEnabled": False,
                "attributes": {"pkce.code.challenge.method": "S256"},
                "protocolMappers": [
                    {
                        "name": "reports",
                        "protocol": "openid-connect",
                        "protocolMapper": "oidc-audience-mapper",
                        "config": {
                            "included.client.audience": "report-agent",
                            "access.token.claim": "true",
                            "introspection.token.claim": "true",
                        },
                    }
                ],
            }
        ],
    }
    imports = home / "data/import"
    imports.mkdir(parents=True)
    (imports / "shield-realm.json").write_text(json.dumps(data))
    env = {"PATH": os.environ["PATH"], "HOME": str(root), "JAVA_OPTS_APPEND": "-Xmx512m -XX:ActiveProcessorCount=2"}
    args = [
        home / "bin/kc.sh",
        "start-dev",
        "--import-realm",
        "--http-host=127.0.0.1",
        "--http-port=0",
        "--hostname=" + base,
        "--https-port=" + str(port),
        "--https-certificate-file=" + str(root / "keycloak.crt"),
        "--https-certificate-key-file=" + str(root / "keycloak.key"),
        "--cache=local",
    ]
    ctx = ssl.create_default_context(cafile=str(root / "keycloak.crt"))
    with (root / "kc.log").open("wb") as logs, httpx.Client(verify=ctx, trust_env=False, timeout=3) as client:
        proc = subprocess.Popen(args, env=env, stdout=logs, stderr=logs, stdin=subprocess.DEVNULL)
        try:
            for _ in range(180):
                if proc.poll() is not None:
                    raise RuntimeError("Keycloak exited")
                try:
                    if client.get(issuer + "/.well-known/openid-configuration").status_code == 200:
                        break
                except httpx.TransportError:
                    pass
                time.sleep(0.5)
            else:
                raise TimeoutError("Keycloak startup")
            yield client, issuer, secret, password
        finally:
            proc.terminate()
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


class Login(HTMLParser):
    action = ""

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if tag == "form" and fields.get("id") == "kc-form-login":
            self.action = fields["action"]


def issue(client, issuer, secret, password):
    # A disposable local realm only. Never follow redirects or print tokens.
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    state = secrets.token_urlsafe(24)
    redirect = "http://127.0.0.1:59721/callback"
    oidc = issuer + "/protocol/openid-connect"
    client.cookies.clear()
    response = client.get(
        oidc + "/auth",
        params={
            "client_id": "report-agent",
            "response_type": "code",
            "scope": "openid",
            "redirect_uri": redirect,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": state,
        },
    )
    form = Login()
    form.feed(response.text)
    if not form.action.startswith(issuer + "/login-actions/"):
        raise ValueError("unexpected Keycloak login form")
    login = client.post(form.action, data={"username": "alice", "password": password})
    location = login.headers.get("location", "")
    if not location.startswith(redirect + "?"):
        raise ValueError("login failed")
    params = parse_qs(urlsplit(location).query)
    if params.get("state") != [state] or params.get("iss") != [issuer]:
        raise ValueError("untrusted response")
    r = client.post(
        oidc + "/token",
        auth=("report-agent", secret),
        data={"grant_type": "authorization_code", "code": params["code"][0], "redirect_uri": redirect, "code_verifier": verifier},
    )
    if r.status_code != 200:
        raise ValueError("code exchange failed")
    return r.json()
