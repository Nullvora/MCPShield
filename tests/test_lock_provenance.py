# SPDX-License-Identifier: Apache-2.0
import json

import pytest
from click.testing import CliRunner
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mcpshield.cli import cli
from mcpshield.drift import file_digest
from mcpshield.provenance import sign_lock, verify_signed_lock
from test_adaptive_pinning import lock


def keys(tmp_path, suffix):
    private = tmp_path / ("private-" + suffix + ".pem")
    public = tmp_path / ("public-" + suffix + ".pem")
    key = Ed25519PrivateKey.generate()
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo))
    return private, public


def test_sign_verify_exact_snapshot_and_no_overwrite(tmp_path):
    private, public = keys(tmp_path, "one")
    path, signature = tmp_path / "lock.json", tmp_path / "lock.sig"
    path.write_text(json.dumps(lock()), encoding="utf-8")
    raw = path.read_bytes()
    with pytest.raises(ValueError, match="digest mismatch"):
        sign_lock(path, private, signature, "sha256:wrong")
    assert not signature.exists()
    assert sign_lock(path, private, signature, file_digest(raw)) == file_digest(raw)
    parsed, actual = verify_signed_lock(path, signature, public)
    assert parsed == json.loads(raw) and actual == file_digest(raw)
    assert path.read_bytes() == raw and len(signature.read_bytes()) == 64
    with pytest.raises(FileExistsError):
        sign_lock(path, private, signature, file_digest(raw))
    path.write_bytes(raw + b"\n")
    with pytest.raises(ValueError, match="verification failed"):
        verify_signed_lock(path, signature, public)


def test_wrong_key_and_signature_refused(tmp_path):
    private, public = keys(tmp_path, "one")
    _, other = keys(tmp_path, "two")
    path, sig = tmp_path / "lock.json", tmp_path / "lock.sig"
    path.write_text(json.dumps(lock()), encoding="utf-8")
    sign_lock(path, private, sig, file_digest(path.read_bytes()))
    with pytest.raises(ValueError, match="verification failed"):
        verify_signed_lock(path, sig, other)
    sig.write_bytes(b"x" * 65)
    with pytest.raises(ValueError):
        verify_signed_lock(path, sig, public)


def test_cli_signed_guard_fails_before_launch(tmp_path, monkeypatch):
    private, public = keys(tmp_path, "one")
    path, sig, log = tmp_path / "lock.json", tmp_path / "lock.sig", tmp_path / "audit.jsonl"
    path.write_text(json.dumps(lock()), encoding="utf-8")
    runner = CliRunner()
    r = runner.invoke(cli, ["sign-lock", str(path), str(sig), "--private-key", str(private),
                            "--reviewed-sha256", file_digest(path.read_bytes())])
    assert r.exit_code == 0, r.output
    r = runner.invoke(cli, ["verify-lock-signature", str(path), str(sig), "--public-key", str(public)])
    assert r.exit_code == 0, r.output
    launched = []
    monkeypatch.setattr("mcpshield.proxy.guard.StdioGuard.run", lambda self: launched.append(self.lock) or 0)
    opts = ["proxy", "--name", "srv", "--lock", str(path), "--lock-signature", str(sig)]
    r = runner.invoke(cli, opts + ["--", "not-launched"])
    assert r.exit_code != 0 and not launched
    opts += ["--lock-public-key", str(public), "--audit-log", str(log)]
    original = path.read_bytes()
    path.write_bytes(original + b"\n")
    r = runner.invoke(cli, opts + ["--", "not-launched"])
    assert r.exit_code != 0 and not launched and not log.exists()
    path.write_bytes(original)
    r = runner.invoke(cli, opts + ["--", "not-launched"])
    assert r.exit_code == 0, r.output
    assert launched == [json.loads(original)]
