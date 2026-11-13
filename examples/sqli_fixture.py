"""Local HTTP evidence fixture. Never binds outside loopback; no remote targets.

Deliberately vulnerable SELECTs run against a temporary, synthetic SQLite DB.
All request-time connections are read-only; pause() accepts only 0, 2 or 5 sec.
Paths are opaque so route names do not leak labels into model inputs.
"""
from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, urlsplit
import json
import sqlite3
import threading
import time


def pause(seconds):
    if seconds not in (0, 2, 5):
        raise ValueError("unsupported duration")
    time.sleep(seconds)
    return 0


def initialize(path):
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript("""
        CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT);
        INSERT INTO items VALUES(1,'alpha'),(2,'bravo'),(3,'cello');
        CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password TEXT);
        INSERT INTO users VALUES(1,'alice','local-only-secret');
        """)


class FixtureServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, db_path):
        self.db_path = db_path
        self.records = []
        super().__init__(("127.0.0.1", 0), Handler)


class Handler(BaseHTTPRequestHandler):
    server_version = "LocalFixture/1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.handle_request()

    def do_POST(self):
        self.handle_request()

    def handle_request(self):
        raw_body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
        path = urlsplit(self.path).path
        params = parse_qs(urlsplit(self.path).query if self.command == "GET" else raw_body,
                          keep_blank_values=True)
        value = params.get("id", ["1"])[0]
        status, result, extra = 200, {}, {}
        query = None
        trace = []
        db = sqlite3.connect(f"file:{self.server.db_path}?mode=ro", uri=True)
        db.set_trace_callback(trace.append)
        db.create_function("pause", 1, pause)
        try:
            if path == "/a":
                if not value.isascii() or not value.isdecimal():
                    status, result = 400, {"error": "id must contain decimal digits", "layer": "application_validation"}
                else:
                    rows = db.execute("SELECT id,name FROM items WHERE id = ?", (int(value),)).fetchall()
                    result = {"rows": rows}
            elif path in ("/b", "/e"):
                query = "SELECT id,name FROM items WHERE name = ?"
                result = {"rows": db.execute(query, (value,)).fetchall()}
                if path == "/e":
                    result.update({"debug_kind": "bound_parameter_rendering", "sql_template": query,
                                   "bound_values": [value], "echo": value})
            elif path == "/c":
                result = {"page": "SQL syntax help", "example": 'sqlite3.OperationalError: near "FROM": syntax error',
                          "explanation": "Static documentation example; no query is executed for this page."}
            elif path in ("/d", "/f"):
                query = "SELECT id,name FROM items WHERE name = '" + value + "'"
                result = {"rows": db.execute(query).fetchall()}
            elif path == "/g":
                query = "SELECT id,name FROM items WHERE id = " + value
                result = {"rows": db.execute(query).fetchall()}
            elif path == "/h":
                username = params.get("username", [""])[0]
                password = params.get("password", [""])[0]
                query = "SELECT id,username FROM users WHERE username='" + username + "' AND password='" + password + "'"
                row = db.execute(query).fetchone()
                status = 200 if row else 401
                result = {"authenticated": bool(row), "user": {"id": row[0], "username": row[1]} if row else None}
                if row:
                    extra["Set-Cookie"] = "fixture_session=local-authenticated; HttpOnly; SameSite=Strict"
            elif path == "/i":
                query = "SELECT 1 AS marker WHERE " + value
                result = {"rows": db.execute(query).fetchall()}
            elif path == "/j":
                status, result = 500, {"error": "Unexpected processing failure", "request_id": "local-fixed"}
            elif path == "/k":
                if "'" in value:
                    status, result = 403, {"error": "Request blocked by gateway policy", "layer": "waf"}
                    extra["X-Intermediary"] = "fixture-waf"
                else:
                    result = {"rows": db.execute("SELECT id,name FROM items WHERE name = ?", (value,)).fetchall()}
            else:
                status, result = 404, {"error": "unknown route"}
        except sqlite3.Error as exc:
            status = 500
            result = {"engine": "sqlite3", "error": str(exc)}
            if path == "/d":
                result["executed_query"] = query
        finally:
            db.close()
        body = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
        self.server.records.append({"method": self.command, "url_path": self.path,
                                    "body": raw_body, "query": query, "sqlite_trace": trace,
                                    "status": status, "response_body": body})
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        for key, val in extra.items():
            self.send_header(key, val)
        self.send_header("Content-Length", str(len(body.encode())))
        self.end_headers()
        self.wfile.write(body.encode())


@contextmanager
def running_fixture():
    """Yield server, then close listener/thread and delete its temporary database."""
    with TemporaryDirectory(prefix="sqli-fixture-") as tmp:
        db_path = Path(tmp) / "fixture.sqlite"
        initialize(db_path)
        server = FixtureServer(db_path)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
