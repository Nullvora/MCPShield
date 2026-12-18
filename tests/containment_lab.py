# SPDX-License-Identifier: Apache-2.0
"""Disposable local resource. Only an unsent draft can be withdrawn."""
import json
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_data_governance import HR, PUBLIC, INTERNAL, DIRECTORY, MARKETING, COMPOSE, guard, call
from test_runstate import provision, reopen


class DraftLab:
    """One synthetic resource per run. The trusted operator key stays outside the DB."""

    def __init__(self, path, run, reviewer):
        self.path, self.run, self.reviewer = path, run, reviewer

    def populate(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TABLE reports (id TEXT PRIMARY KEY, owner TEXT, state TEXT, revision INTEGER)")
            db.execute("CREATE TABLE evidence (id TEXT PRIMARY KEY, decision BLOB, signature BLOB)")
            db.executemany("INSERT INTO reports VALUES (?, ?, ?, 1)",
                           [(i, self.run.binding.digest, state) for i, state in (("A", "draft"), ("B", "sent"))])

    def decision(self, item, revision):
        state = self.run.snapshot()
        if state.status != "revoked":
            raise PermissionError("revoke the run before remediation")
        return json.dumps(["lab.withdraw-draft.v1", self.run.binding.digest, state.revision, item, revision],
                          separators=(",", ":")).encode()

    def withdraw(self, item, revision, approval):
        decision = self.decision(item, revision)
        self.reviewer.verify(approval, decision)
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT state, revision FROM reports WHERE id=? AND owner=?",
                             (item, self.run.binding.digest)).fetchone()
            recorded = db.execute("SELECT decision, signature FROM evidence WHERE id=?", (item,)).fetchone()
            if recorded:
                if recorded == (decision, approval) and row == ("withdrawn", revision + 1):
                    return "already_withdrawn"
                raise PermissionError("conflicting evidence")
            if row == ("sent", revision):
                return "human_review_required"
            if row != ("draft", revision):
                raise PermissionError("stale or unknown draft")
            db.execute("INSERT INTO evidence VALUES (?,?,?)", (item, decision, approval))
            changed = db.execute("UPDATE reports SET state='withdrawn',revision=revision+1 "
                                 "WHERE id=? AND owner=? AND state='draft' AND revision=?",
                                 (item, self.run.binding.digest, revision))
            if changed.rowcount != 1:
                raise RuntimeError("withdrawal failed")
            return "withdrawn"


def demo(folder):
    key = Ed25519PrivateKey.generate()
    run = provision(folder, quarantine=True)
    lab = DraftLab(folder / "lab.db", run, key.public_key())
    lab.populate()
    source = guard(reopen(run), "source", [HR, MARKETING, DIRECTORY])
    sink = guard(reopen(run), "sink", [PUBLIC, INTERNAL, COMPOSE])
    if not call(source, HR) or call(sink, PUBLIC) or call(sink, INTERNAL, 3):
        raise RuntimeError("guard outcome mismatch")
    held = run.snapshot()
    if held.status != "quarantined":
        raise RuntimeError("run was not quarantined")
    run.control("revoked", expected_revision=held.revision)
    a = key.sign(lab.decision("A", 1))
    b = key.sign(lab.decision("B", 1))
    outcomes = [lab.withdraw("A", 1, a), lab.withdraw("A", 1, a), lab.withdraw("B", 1, b)]
    if outcomes != ["withdrawn", "already_withdrawn", "human_review_required"]:
        raise RuntimeError("remediation outcome mismatch")
    return {"run": run.snapshot().status, "draft": outcomes[0], "retry": outcomes[1], "sent": outcomes[2]}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as root:
        print(json.dumps(demo(Path(root).resolve()), sort_keys=True))
