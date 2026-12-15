# SPDX-License-Identifier: Apache-2.0
import time
from dataclasses import replace

import pytest
from authorization_lab import BINDING, dispatch, fixture, guard

from mcpshield.proxy.authorization import provision_ledger
from mcpshield.proxy.identity import KeycloakSession, _unique


@pytest.fixture
def session(tmp_path):
    return KeycloakSession("https://issuer.invalid/realms/lab", "client", "reports", "synthetic-secret", "synthetic-token", tmp_path / "ca")


def claims():
    now = int(time.time())
    return dict(
        iss="https://issuer.invalid/realms/lab",
        active=True,
        typ="Bearer",
        azp="client",
        client_id="client",
        aud=["reports", "client"],
        iat=now - 10,
        exp=now + 60,
        sub="alice",
        sid="sid-A",
    )


@pytest.mark.parametrize(
    "bad",
    [
        {"active": False},
        {"active": 1},
        {"iss": "https://different.invalid"},
        {"typ": "Refresh"},
        {"azp": "other"},
        {"client_id": "other"},
        {"aud": "other"},
        {"aud": ["reports", 1]},
        {"aud": None},
        {"sub": ""},
        {"sid": None},
        {"iat": True},
        {"exp": 1},
        {"exp": "invalid"},
        {"nbf": 9999999999},
        {"iat": 9999999999},
    ],
)
def test_untrusted_identity(session, bad):
    with pytest.raises(PermissionError):
        session._claims({**claims(), **bad})


def test_scoped_identity_and_secret_repr(session):
    principal, sid = session._claims(claims())
    assert sid == "sid-A" and principal.startswith("sha256:")
    assert session._claims(dict(claims(), aud="reports")) == (principal, sid)
    other = replace(session, issuer="https://other.invalid")
    assert other._claims(dict(claims(), iss=other.issuer))[0] != principal
    assert "synthetic-" not in repr(session)
    with pytest.raises(ValueError):
        _unique([("active", True), ("active", False)])


@pytest.mark.parametrize(
    "issuer", ["http://insecure.invalid", "https://user@issuer.invalid", "https://issuer.invalid?bad", "https://issuer.invalid/"]
)
def test_config(session, issuer):
    with pytest.raises(ValueError):
        replace(session, issuer=issuer)


def test_revocation_during_lookup(session, tmp_path, monkeypatch):
    path = tmp_path / "ledger"
    provision_ledger(path)
    auth, _ = fixture(path)
    calls = []

    def authenticate(self):
        calls.append(1)
        if len(calls) == 2:
            raise PermissionError
        return BINDING.principal, BINDING.session

    monkeypatch.setattr(KeycloakSession, "authenticate", authenticate)
    guarded = replace(auth, lookup=session.protect(auth.lookup))
    assert not dispatch(guard(guarded))
    assert dispatch(guard(guarded))
    assert len(calls) == 4


@pytest.mark.parametrize("mismatch", ["principal", "session", "audience"])
def test_mismatch_before_provider(session, monkeypatch, mismatch):
    monkeypatch.setattr(KeycloakSession, "authenticate", lambda self: (BINDING.principal, BINDING.session))
    assert session.protect(lambda _: pytest.fail("unexpected provider request"))(replace(BINDING, **{mismatch: "other"})) is None


def test_child_receives_only_explicit_environment(tmp_path, monkeypatch):
    import subprocess

    path = tmp_path / "spent"
    provision_ledger(path)
    auth, _ = fixture(path)
    g = guard(auth)
    g.env = {"LAB_VAR": "explicit", "MCPSHIELD_AUDIT_KEY": "synthetic"}
    monkeypatch.setenv("LAB_CREDENTIAL", "do-not-forward")

    def inspect_spawn(*args, **kwargs):
        assert kwargs["env"] == {"LAB_VAR": "explicit"}
        raise OSError("stop after environment inspection")

    monkeypatch.setattr(subprocess, "Popen", inspect_spawn)
    with pytest.raises(OSError, match="environment inspection"):
        g.run()


def test_identity_provider_errors_block_before_spend(session, tmp_path, monkeypatch):
    path = tmp_path / "spent"
    provision_ledger(path)
    auth, _ = fixture(path)

    def timeout(self):
        raise TimeoutError("provider detail")

    monkeypatch.setattr(KeycloakSession, "authenticate", timeout)
    assert not dispatch(guard(replace(auth, lookup=session.protect(auth.lookup))))
    assert dispatch(guard(auth))
