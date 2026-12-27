"""A deliberately weak product search, only for the virtual patch test. It listens on 127.0.0.1 and holds invented data.

The query is glued together on purpose (CWE-89). Never copy this into a real service.
"""
import json
import sqlite3
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from blue.response.web_filter import matching_rule


class LabShop:
    def __init__(self):
        self.filter_on = False
        self.seen: list[tuple[str, str | None]] = []      # (request, matching rule): the filter's log
        self.lock = threading.Lock()
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.executescript("CREATE TABLE products(name TEXT); INSERT INTO products VALUES"
                              "('red cup'),('blue cup'),('green plate');")

    def handle(self, target: str) -> tuple[int, list[str]]:
        rule = matching_rule(target)
        self.seen.append((target, rule))
        if rule and self.filter_on:
            return 403, []
        text = parse_qs(urlsplit(target).query).get("q", [""])[0]
        try:
            with self.lock:
                rows = self.db.execute(f"SELECT name FROM products WHERE name = '{text}'").fetchall()
        except sqlite3.Error:
            return 500, []
        return 200, [name for name, in rows]


@contextmanager
def running():
    """(base address, shop). Stops when the block ends."""
    shop = LabShop()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            status, products = shop.handle(self.path)
            body = json.dumps(products).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", shop
    finally:
        server.shutdown()
        server.server_close()
