# SPDX-License-Identifier: Apache-2.0
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest
from containment_lab import DraftLab, demo
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_runstate import provision


def test_synthetic_incident(tmp_path):
    assert demo(tmp_path) == {"run": "revoked", "draft": "withdrawn", "retry": "already_withdrawn",
                              "sent": "human_review_required"}


def test_restricted_remediation_and_concurrent_duplicate(tmp_path):
    key = Ed25519PrivateKey.generate()
    run = provision(tmp_path)
    lab = DraftLab(tmp_path / "reports", run, key.public_key())
    lab.populate()
    with pytest.raises(PermissionError):
        lab.decision("A", 1)
    run.control("revoked", expected_revision=0)
    decision = lab.decision("A", 1)
    approval = key.sign(decision)
    with pytest.raises(InvalidSignature):
        lab.withdraw("B", 1, approval)
    with pytest.raises(InvalidSignature):
        lab.withdraw("A", 1, Ed25519PrivateKey.generate().sign(decision))
    with pytest.raises(PermissionError):
        lab.withdraw("A", 2, key.sign(lab.decision("A", 2)))
    with closing(sqlite3.connect(lab.path)) as db:
        db.execute("CREATE TRIGGER fault BEFORE UPDATE ON reports BEGIN SELECT RAISE(ABORT,'fault'); END")
        with pytest.raises(sqlite3.IntegrityError):
            lab.withdraw("A", 1, approval)
        assert db.execute("SELECT COUNT(*) FROM evidence").fetchone() == (0,)
        assert db.execute("SELECT state FROM reports WHERE id='A'").fetchone() == ("draft",)
        db.execute("DROP TRIGGER fault")
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: lab.withdraw("A", 1, approval), range(2)))
        assert sorted(results) == ["already_withdrawn", "withdrawn"]
        assert db.execute("SELECT * FROM evidence").fetchall() == [("A", decision, approval)]
        assert db.execute("SELECT state,revision FROM reports ORDER BY id").fetchall() == [("withdrawn", 2), ("sent", 1)]
