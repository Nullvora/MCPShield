# SPDX-License-Identifier: Apache-2.0
"""Disposable cluster only. Never accepts a DSN or an existing data directory."""

import os
import secrets
import socket
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

import psycopg
from psycopg.conninfo import make_conninfo

from mcpshield.proxy.postgres import PostgresLedger

SQL = Path(__file__).resolve().parents[1] / "examples/distributed/provision.sql"


class Cluster:
    def __init__(self, root):
        self.root = root
        self.bin = Path(os.environ["MCPSHIELD_PG_BIN"]).resolve(strict=True)
        self.env = {"PATH": os.defpath, "LC_ALL": "C"}
        self.data = root / "data"
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.password = secrets.token_hex(24)
        self.admin = make_conninfo(
            host="127.0.0.1",
            user="lab_admin",
            dbname="postgres",
            port=self.port,
            password=self.password,
            sslmode="verify-full",
            sslrootcert=str(self.data / "server.crt"),
        )
        self.running = False

    def run(self, executable, *args):
        subprocess.run([self.bin / executable, "-D", self.data, *args], env=self.env, check=True, stdout=subprocess.DEVNULL, timeout=45)

    def start(self):
        try:
            self.run("pg_ctl", "-w", "-l", self.root / "log", "start")
        except subprocess.CalledProcessError:
            raise RuntimeError((self.root / "log").read_text()) from None
        self.running = True

    def stop(self):
        self.run("pg_ctl", "-w", "-m", "fast", "stop")
        self.running = False

    def provision(self):
        pwfile = self.root / "password"
        pwfile.write_text(self.password + "\n")
        self.run(
            "initdb", "-U", "lab_admin", "--auth-local=reject", "--auth-host=scram-sha-256", "--pwfile", pwfile, "--no-locale", "-E", "UTF8"
        )
        pwfile.unlink()
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-keyout",
                "server.key",
                "-out",
                "server.crt",
            ],
            cwd=self.data,
            stderr=subprocess.PIPE,
            check=True,
        )
        (self.data / "server.key").chmod(0o600)
        (self.data / "pg_hba.conf").write_text("hostssl all all 127.0.0.1/32 scram-sha-256\n")
        with (self.data / "postgresql.conf").open("a") as config:
            config.write(f"\nlisten_addresses = '127.0.0.1'\nunix_socket_directories = ''\nport = {self.port}\nssl = on\n")
        runtime_password = secrets.token_hex(24)
        self.start()
        with psycopg.connect(self.admin, autocommit=True) as db:
            db.execute(psycopg.sql.SQL("CREATE ROLE mcpshield_guard LOGIN PASSWORD {}").format(psycopg.sql.Literal(runtime_password)))
            db.execute("CREATE ROLE ledger_owner NOLOGIN")
            db.execute("GRANT CREATE ON DATABASE postgres TO ledger_owner")
            db.execute("SET ROLE ledger_owner")
            db.execute(SQL.read_text())
            uid = db.execute("SELECT ledger_id FROM mcpshield.clock").fetchone()[0]
            self.version = db.info.server_version
        self.ledger = PostgresLedger(make_conninfo(self.admin, user="mcpshield_guard", password=runtime_password), uid)


@contextmanager
def cluster():
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="shield-") as tmp:
        pg = Cluster(Path(tmp))
        try:
            pg.provision()
            yield pg
        finally:
            if pg.running:
                pg.stop()
