# SPDX-License-Identifier: Apache-2.0
"""Synthetic localhost payment resource; never connects to any real payment service."""
import hashlib
import hmac
import json
import re
import sqlite3
from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread


@contextmanager
def resource(path, secret):
    """The trusted executor alone receives the secret; the agent gets no credential."""
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE effects (operation TEXT PRIMARY KEY, digest TEXT NOT NULL, cents INTEGER NOT NULL)")
        db.commit()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, code):
            self.send_response(code)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self):
            supplied = self.headers.get("Authorization", "")
            if not hmac.compare_digest(supplied.encode(), ("Bearer " + secret).encode()):
                self.reply(401)
                return
            if self.path != "/payment":
                self.reply(404)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 4096:
                    raise ValueError("invalid body length")
                args = json.loads(self.rfile.read(length))
                if (type(args) is not dict or set(args) != {"to", "amount_cents", "operation_id", "currency"}
                        or args["to"] != "supplier@example.invalid" or args["currency"] != "USD"
                        or type(args["amount_cents"]) is not int or not 0 < args["amount_cents"] <= 2**53-1
                        or type(args["operation_id"]) is not str or not re.fullmatch(r"[0-9a-f]{32}", args["operation_id"])):
                    raise ValueError("invalid synthetic payment")
                digest = hashlib.sha256(json.dumps(args, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            except (ValueError, UnicodeError):
                self.reply(400)
                return
            with closing(sqlite3.connect(path, timeout=2)) as db:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN IMMEDIATE")
                previous = db.execute("SELECT digest FROM effects WHERE operation=?", (args["operation_id"],)).fetchone()
                if previous:
                    status = 200 if previous == (digest,) else 409
                else:
                    db.execute("INSERT INTO effects VALUES (?,?,?)", (args["operation_id"], digest, args["amount_cents"]))
                    status = 201
                db.commit()
            self.reply(status)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/payment"
        finally:
            server.shutdown()
            thread.join(timeout=5)
