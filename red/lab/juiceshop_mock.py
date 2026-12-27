"""
A tiny MOCK of the handful of OWASP Juice Shop endpoints the JuiceShopModule probes, used
only to unit-test the adapter's detection/verification logic offline (127.0.0.1, inside the
allowlist). It reproduces Juice Shop's *vulnerable behaviour* for these routes:

  POST /rest/user/login          — SQLi login bypass (email concatenated into SQL)
  GET  /rest/products/search     — error-based SQLi (raw SQLITE_ERROR surfaced)
  GET  /ftp                      — browsable sensitive directory listing
  GET  /metrics                  — unauthenticated Prometheus metrics
  GET  /rest/basket/<id>         — BOLA (returns any basket regardless of token)

The REAL validation is against a running Juice Shop container; this mock just proves the
module fires on the documented responses and never fires without them.
"""

from __future__ import annotations

import re
import threading

from flask import Flask, Response, jsonify, request
from werkzeug.serving import make_server

_USERS = {1: "admin@juice-sh.op", 2: "jim@juice-sh.op", 3: "bender@juice-sh.op"}
_SQLI = re.compile(r"'\s*(or|--)", re.IGNORECASE)


def create_app() -> Flask:
    app = Flask(__name__)

    @app.post("/rest/user/login")
    def login():
        body = request.get_json(silent=True) or {}
        email = str(body.get("email", ""))
        # Vulnerable: the email is concatenated into SQL, so a tautology authenticates
        # as the first row (admin) without a valid password.
        if _SQLI.search(email):
            return jsonify({"authentication": {"token": "eyJmock.sqli.token",
                                               "bid": 1, "umail": _USERS[1]}})
        return Response('{"error":"invalid"}', status=401, mimetype="application/json")

    @app.get("/rest/products/search")
    def search():
        q = request.args.get("q", "")
        if "'" in q or ")" in q:   # injection breaks the concatenated query
            return Response('{"error":{"message":"SQLITE_ERROR: unrecognized token"}}',
                            status=500, mimetype="application/json")
        return jsonify({"status": "success", "data": []})

    @app.get("/ftp")
    def ftp():
        return ('<html><body><ul>'
                '<li><a href="acquisitions.md">acquisitions.md</a></li>'
                '<li><a href="coupons_2013.md.bak">coupons_2013.md.bak</a></li>'
                '</ul></body></html>')

    @app.get("/metrics")
    def metrics():
        return Response("# HELP nodejs_heap_size_total_bytes Process heap.\n"
                        "nodejs_heap_size_total_bytes 1234567\n", mimetype="text/plain")

    @app.get("/rest/basket/<int:bid>")
    def basket(bid: int):
        # BOLA: returns the basket for any id, ignoring whose token is presented.
        return jsonify({"status": "success",
                        "data": {"id": bid, "UserId": bid, "Products": []}})

    return app


class JuiceShopMock:
    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self._srv = make_server(host, port, create_app(), threaded=True)
        self.host, self.port = self._srv.server_address[0], self._srv.server_address[1]
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def __enter__(self):
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._srv.shutdown()
