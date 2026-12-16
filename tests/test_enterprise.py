# SPDX-License-Identifier: Apache-2.0
"""Offline Entra, guard and Sentinel contract checks. No tenant or network required."""

import json
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import httpx
import jwt
from authorization_lab import APPROVED, BINDING, dispatch, fixture, guard
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key

from mcpshield.auditlog import AuditLog
from mcpshield.proxy.authorization import provision_ledger
from mcpshield.proxy.entra import EntraSession
from mcpshield.sentinel import SentinelExport, project


class Enterprise(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = generate_private_key(public_exponent=65537, key_size=2048)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / "keys.json"
        now = int(time.time())
        tenant, audience, client = (str(uuid4()) for _ in range(3))
        issuer = f"https://login.microsoftonline.com/{tenant}/v2.0"
        self.claims = dict(iss=issuer, aud=audience, azp=client, tid=tenant, sub="subject", sid="test-session",
                           oid=str(uuid4()), scp="other Reports.Send", ver="2.0", iat=now, nbf=now, exp=now + 600)
        self.jwk = dict(json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key())), kid="approved", use="sig")
        self.snapshot = dict(keys=[self.jwk], issuer=issuer, valid_until=now + 900)
        self.path.write_text(json.dumps(self.snapshot))
        self.session = EntraSession(tenant, audience, client, "Reports.Send", self.path, self.encode())
        self.export = SentinelExport("lab.region-1.ingest.monitor.azure.com", "dcr-" + "a" * 32)

    def encode(self, **changes):
        return jwt.encode({**self.claims, **changes}, self.key, algorithm="RS256", headers={"kid": "approved"})

    def auth(self):
        principal, sid = self.session.authenticate()
        path = self.root / "ledger"
        provision_ledger(path)
        binding = replace(BINDING, principal=principal, session=sid, audience=self.session.audience)
        auth, _ = fixture(path, binding)
        return replace(auth, principal=principal, session=sid, audience=binding.audience, lookup=self.session.protect(auth.lookup))

    def test_claim_boundaries(self):
        for change in (dict(tid=str(uuid4())), dict(iss="other"), dict(aud=str(uuid4())), dict(azp=str(uuid4())),
                       dict(scp="Reports.Send.All"), dict(sid=""), dict(oid=""), dict(exp=1), dict(iat=True),
                       dict(nbf=int(time.time()) + 60), dict(idtyp="app"), dict(ver="1.0"), dict(aud=[self.session.audience])):
            with self.subTest(field=list(change)), self.assertRaises((ValueError, PermissionError, jwt.PyJWTError)):
                replace(self.session, access_token=self.encode(**change)).authenticate()

    def test_invalid_signature(self):
        other = generate_private_key(public_exponent=65537, key_size=2048)
        token = jwt.encode(self.claims, other, algorithm="RS256", headers={"kid": "approved"})
        with self.assertRaises(jwt.InvalidSignatureError):
            replace(self.session, access_token=token).authenticate()
        self.assertNotIn(self.session.access_token, repr(self.session))

    def test_key_trust(self):
        for change in (dict(valid_until=1), dict(issuer="other"), dict(keys=[]), dict(keys=[self.jwk] * 2),
                       dict(keys=[dict(self.jwk, use="enc")]), dict(keys=[dict(self.jwk, issuer="other")])):
            self.path.write_text(json.dumps({**self.snapshot, **change}))
            with self.assertRaises(PermissionError):
                self.session.authenticate()

    def test_context_and_grant_deadline(self):
        auth = self.auth()
        for changed in (dict(principal="other"), dict(session="other"), dict(audience="other")):
            self.assertFalse(dispatch(guard(replace(auth, **changed))))
        self.path.write_text(json.dumps(dict(self.snapshot, valid_until=int(time.time()) + 60)))
        self.assertFalse(dispatch(guard(auth)))
        self.path.write_text(json.dumps(self.snapshot))
        self.assertTrue(dispatch(guard(auth)))

    def test_retirement_during_lookup(self):
        auth = self.auth()

        def retire(binding):
            grant = auth.lookup(binding)
            self.path.unlink()
            return grant

        self.assertFalse(dispatch(guard(replace(auth, lookup=self.session.protect(retire)))))
        self.assertFalse(dispatch(guard(auth)))

    def test_guard_to_monitor(self):
        log = self.root / "audit"
        g = guard(self.auth(), audit=AuditLog(log))
        self.assertFalse(dispatch(g, dict(APPROVED, to="changed@example.invalid")))
        self.assertTrue(dispatch(g, rid=3))
        self.assertFalse(dispatch(g, rid=4))
        records = [json.loads(line) for line in log.read_text().splitlines()]
        requests = []

        def receive(request):
            requests.append(request)
            return httpx.Response(204)

        client = httpx.Client(transport=httpx.MockTransport(receive))
        with patch("mcpshield.sentinel.httpx.Client", return_value=client) as factory:
            self.assertEqual(self.export.upload(records, lambda scope: "fixture"), 3)
            factory.assert_called_once_with(trust_env=False, timeout=5, follow_redirects=False)
        request, = requests
        self.assertEqual(request.method, "POST")
        self.assertEqual(request.url.host, self.export.host)
        self.assertEqual(request.headers["authorization"], "Bearer fixture")
        rows = json.loads(request.content)
        self.assertEqual([r["Decision"] for r in rows], ["Blocked", "GrantConsumed", "Blocked"])
        for row in rows:
            self.assertEqual(set(row), {"Sequence", "TimeGenerated", "Decision"})
        for canary in ("fixture", "test-session", "sample", "@example.invalid", "send_report"):
            self.assertNotIn(canary, request.content.decode())

    def test_monitor_failure(self):
        src = dict(event="grant_consumed", seq=1, ts="2026-01-01T00:00:00+00:00", arguments="hidden")
        for code in (302, 401, 429, 500):
            client = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(code)))
            with patch("mcpshield.sentinel.httpx.Client", return_value=client), self.assertRaises(RuntimeError):
                self.export.upload([src], lambda _: "fixture")
        self.assertIsNone(project({"event": "other"}))
        self.assertEqual(self.export.upload([], lambda _: self.fail()), 0)
        with self.assertRaises(ValueError):
            self.export.upload([src] * 501, lambda _: self.fail())
        for host in ("example.invalid", self.export.host + "/other", self.export.host + ".invalid"):
            with self.assertRaises(ValueError):
                replace(self.export, host=host)
