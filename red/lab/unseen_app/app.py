"""
"BlogBox" — a SECOND deliberately-vulnerable lab app, deliberately given routes the engine
was NEVER tuned for (/catalog, /article, /contact — nothing like PayLite's /orders, /search,
/greet). It exists to prove the engine can attack an UNSEEN target: the generic crawler
(recon.crawler) discovers the parameters here with zero hard-coding, and GenericWebModule
exploits them.

Vulnerabilities planted (each VERIFIABLE from the live response, so no false positives):
  GET  /catalog?keyword=   reflected XSS (HTML text) + SQL injection (error + boolean) in one param
  GET  /article?id=        error-based SQL injection in a numeric parameter
  POST /contact            reflected XSS (double-quoted attribute) in the 'message' field
                           ('email' is safely encoded -> correctly yields NO finding)

Served on loopback only (127.0.0.1), inside the hard-coded allowlist, like every lab target.
"""

from __future__ import annotations

import sqlite3
import threading

from flask import Flask, request
from werkzeug.serving import make_server

_PRODUCTS = [("Laptop Pro", 1299), ("Coffee Mug", 12), ("Test Widget", 5), ("Desk Lamp", 29)]
_ARTICLES = [(1, "Welcome", "Hello world"), (2, "Security", "Stay safe online")]


def _db() -> sqlite3.Connection:
    """A fresh in-memory DB per request (cheap, thread-safe, deterministic)."""
    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE products (name TEXT, price INTEGER)")
    con.executemany("INSERT INTO products VALUES (?, ?)", _PRODUCTS)
    con.execute("CREATE TABLE articles (id INTEGER, title TEXT, body TEXT)")
    con.executemany("INSERT INTO articles VALUES (?, ?, ?)", _ARTICLES)
    return con


def create_app() -> Flask:
    app = Flask(__name__)

    @app.get("/")
    def home():
        return (
            "<html><body><h1>BlogBox</h1>"
            '<ul>'
            '<li><a href="/catalog?keyword=laptop">Catalog</a></li>'
            '<li><a href="/article?id=1">Latest article</a></li>'
            '<li><a href="/contact">Contact us</a></li>'
            '</ul></body></html>'
        )

    @app.get("/catalog")
    def catalog():
        keyword = request.args.get("keyword", "")
        # VULN 1: keyword reflected into HTML text with no encoding (reflected XSS).
        html = f"<html><body><h1>Catalog</h1><p>Results for {keyword}</p>"
        # VULN 2: keyword concatenated into SQL (error-based + boolean-based injectable).
        con = _db()
        try:
            rows = con.execute(
                "SELECT name, price FROM products WHERE name LIKE '%" + keyword + "%'"
            ).fetchall()
            html += "<ul>" + "".join(f"<li>{n} — ${p}</li>" for n, p in rows) + "</ul>"
        except Exception as e:   # noqa: BLE001 — surfacing the DB error IS the vuln
            html += f"<pre>SQLITE_ERROR: {e}</pre>"
        finally:
            con.close()
        return html + "</body></html>"

    @app.get("/article")
    def article():
        aid = request.args.get("id", "1")
        con = _db()
        try:
            # VULN 3: id concatenated into a numeric SQL context (error-based injectable).
            row = con.execute(
                "SELECT title, body FROM articles WHERE id = " + aid
            ).fetchone()
            if row:
                return f"<html><body><h1>{row[0]}</h1><p>{row[1]}</p></body></html>"
            return "<html><body><p>No such article.</p></body></html>"
        except Exception as e:   # noqa: BLE001
            return f"<html><body><pre>SQLITE_ERROR: {e}</pre></body></html>", 500
        finally:
            con.close()

    @app.get("/contact")
    def contact_form():
        return (
            "<html><body><h1>Contact</h1>"
            '<form action="/contact" method="post">'
            '<input name="email" type="text" placeholder="email">'
            '<textarea name="message"></textarea>'
            '<input type="submit" value="Send">'
            "</form></body></html>"
        )

    @app.post("/contact")
    def contact_submit():
        message = request.form.get("message", "")
        email = request.form.get("email", "")
        # VULN 4: message reflected into a double-quoted attribute (reflected XSS).
        # email is HTML-escaped on purpose -> a safe param that must NOT be flagged.
        safe_email = (email.replace("&", "&amp;").replace("<", "&lt;")
                      .replace(">", "&gt;").replace('"', "&quot;"))
        return (
            "<html><body><h1>Contact</h1><p>Thanks! We received:</p>"
            f'<input name="message" value="{message}" readonly>'
            f'<p>Reply to: {safe_email}</p>'
            "</body></html>"
        )

    return app


class UnseenLabServer:
    """Runs BlogBox on a loopback port in a background thread (demo + tests)."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self._srv = make_server(host, port, create_app(), threaded=True)
        self.host, self.port = self._srv.server_address[0], self._srv.server_address[1]
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> "UnseenLabServer":
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._srv.shutdown()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()
