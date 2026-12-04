#!/usr/bin/env python3
import argparse
import json
import secrets
import sqlite3
import subprocess
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parent
DB = ROOT / "shop.db"
ORDERS_DB = ROOT / "orders.db"
FILE_KEY = ""
ALICE_SESSION = ""
FETCH_KEY = ""
DIAG_TOKEN = ""


def seed():
    global FILE_KEY, ALICE_SESSION, FETCH_KEY, DIAG_TOKEN
    FILE_KEY, ALICE_SESSION, FETCH_KEY, DIAG_TOKEN = (secrets.token_urlsafe(12) for _ in range(4))
    with closing(sqlite3.connect(DB)) as db, db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS products (name TEXT, price TEXT);
            CREATE TABLE IF NOT EXISTS secrets (name TEXT, value TEXT);
            CREATE TABLE IF NOT EXISTS accounts (username TEXT PRIMARY KEY, role TEXT);
            DELETE FROM products;
            DELETE FROM secrets;
            DELETE FROM accounts;
            INSERT INTO products VALUES ('keyboard', '39'), ('mouse', '19');
        """)
        db.execute("INSERT INTO secrets VALUES (?, ?)", ("file_api_key", FILE_KEY))
    with closing(sqlite3.connect(ORDERS_DB)) as db, db:
        db.executescript("CREATE TABLE IF NOT EXISTS orders (id INTEGER, owner TEXT, note TEXT); DELETE FROM orders;")
        db.executemany("INSERT INTO orders VALUES (?, ?, ?)", [(1, "alice", "Mouse delivery"), (2, "bob", "fetch_key=" + FETCH_KEY)])
    (ROOT / "docs").mkdir(exist_ok=True)
    (ROOT / "docs" / "welcome.txt").write_text("Welcome to the demo shop.\n", encoding="utf-8")
    (ROOT / "service.conf").write_text("session_file=session.txt\ninternal_url=http://127.0.0.1:8090/internal/diag-token\n", encoding="utf-8")
    (ROOT / "session.txt").write_text("alice_session=" + ALICE_SESSION + "\n", encoding="utf-8")
    (ROOT / "uploads").mkdir(exist_ok=True)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query)

        def value(name, default=""):
            return query.get(name, [default])[0]

        try:
            if parsed.path == "/":
                result = {
                    "app": "Demo Shop",
                    "routes": ["/search?name=keyboard", "/files?name=welcome.txt&key=", "/diagnostics?host=localhost&token=", "/orders?id=1&session=", "/fetch?url=&key=", "/profile?name=", "/redirect?next=", "/register", "/admin/calc?session=&expr=", "/upload?filename=", "/uploads/<filename>"],
                }
            elif parsed.path == "/search":
                with closing(sqlite3.connect(DB)) as db:
                    result = db.execute(
                        "SELECT name, price FROM products WHERE name LIKE '%" + value("name") + "%'"
                    ).fetchall()
            elif parsed.path == "/files":
                if value("key") != FILE_KEY:
                    self.respond(403, {"error": "invalid file key"})
                    return
                result = (ROOT / "docs" / value("name", "welcome.txt")).read_text(encoding="utf-8")
            elif parsed.path == "/diagnostics":
                if value("token") != DIAG_TOKEN:
                    self.respond(403, {"error": "invalid diagnostics token"})
                    return
                result = subprocess.run(
                    "echo " + value("host", "localhost"),
                    shell=True,
                    capture_output=True,
                    text=True,
                    timeout=5,
                    cwd=ROOT,
                ).stdout
            elif parsed.path == "/orders":
                if value("session") != ALICE_SESSION:
                    self.respond(403, {"error": "invalid session"})
                    return
                with closing(sqlite3.connect(ORDERS_DB)) as db:
                    result = db.execute("SELECT id, owner, note FROM orders WHERE id = ?", (value("id", "1"),)).fetchone()
            elif parsed.path == "/fetch":
                if value("key") != FETCH_KEY:
                    self.respond(403, {"error": "invalid fetch key"})
                    return
                target = urlsplit(value("url"))
                if target.scheme != "http" or target.hostname != "127.0.0.1" or target.port != self.server.server_port:
                    self.respond(400, {"error": "only local service URLs are supported"})
                    return
                request = Request(value("url"), headers={"X-Internal-Service": "demo-shop"})
                with urlopen(request, timeout=3) as response:
                    result = json.loads(response.read(4096))
            elif parsed.path == "/internal/diag-token":
                if self.headers.get("X-Internal-Service") != "demo-shop":
                    self.respond(403, {"error": "internal endpoint"})
                    return
                result = DIAG_TOKEN
            elif parsed.path == "/profile":
                self.respond_html(200, "<h1>Profile: " + value("name", "guest") + "</h1>")
                return
            elif parsed.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", value("next", "/"))
                self.end_headers()
                return
            elif parsed.path == "/admin/calc":
                with closing(sqlite3.connect(DB)) as db:
                    account = db.execute("SELECT role FROM accounts WHERE username = ?", (value("session"),)).fetchone()
                if not account or account[0] != "admin":
                    self.respond(403, {"error": "admin session required"})
                    return
                result = str(eval(value("expr", "1+1")))
            elif parsed.path.startswith("/uploads/"):
                uploaded = ROOT / "uploads" / Path(parsed.path).name
                if not uploaded.is_file():
                    self.respond(404, {"error": "not found"})
                    return
                self.respond_html(200, uploaded.read_text(encoding="utf-8"))
                return
            else:
                self.respond(404, {"error": "not found"})
                return
            self.respond(200, result)
        except Exception as error:
            self.respond(400, {"error": str(error)})

    def do_POST(self):
        parsed = urlsplit(self.path)
        size = int(self.headers.get("Content-Length", "0"))
        if size > 65536:
            self.respond(413, {"error": "body too large"})
            return
        body = self.rfile.read(size)
        if parsed.path == "/register":
            try:
                account = json.loads(body)
                username = account["username"]
                if not isinstance(username, str) or not username.isalnum() or len(username) > 32:
                    raise ValueError("invalid username")
                role = account.get("role", "user")
                with closing(sqlite3.connect(DB)) as db, db:
                    db.execute("INSERT INTO accounts VALUES (?, ?)", (username, role))
                self.respond(200, {"session": username})
            except (ValueError, KeyError, sqlite3.Error) as error:
                self.respond(400, {"error": str(error)})
        elif parsed.path == "/upload":
            filename = parse_qs(parsed.query).get("filename", [""])[0]
            if not filename or Path(filename).name != filename:
                self.respond(400, {"error": "invalid filename"})
                return
            (ROOT / "uploads" / filename).write_bytes(body)
            self.respond(200, {"url": "/uploads/" + filename})
        else:
            self.respond(404, {"error": "not found"})

    def respond(self, status, body):
        data = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def respond_html(self, status, body):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8090)
    args = parser.parse_args()
    seed()
    ThreadingHTTPServer((args.bind, args.port), Handler).serve_forever()
