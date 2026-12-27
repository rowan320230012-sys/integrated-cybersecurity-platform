"""
Out-of-band (OOB) callback listener — proves BLIND SSRF (and can prove blind XSS/RCE
callbacks too). Part of M04-02.

Idea: we give the target a unique URL that points back at THIS listener, carrying a random
token (e.g. http://127.0.0.1:<port>/oob/<token>). If the target is tricked into fetching
server-side (SSRF), our listener records a hit for that token. A recorded hit is
deterministic proof the server made the request — not a guess.

The listener binds to 127.0.0.1 only (loopback), so it is itself inside the allowlist and
never exposed off the machine.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class _Registry:
    def __init__(self):
        self.hits: dict[str, list[dict]] = {}
        self.lock = threading.Lock()

    def record(self, token: str, info: dict):
        with self.lock:
            self.hits.setdefault(token, []).append(info)

    def was_hit(self, token: str) -> bool:
        with self.lock:
            return bool(self.hits.get(token))

    def get(self, token: str) -> list[dict]:
        with self.lock:
            return list(self.hits.get(token, []))


class OOBListener:
    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self.registry = _Registry()
        registry = self.registry

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                token = self.path.rstrip("/").rsplit("/", 1)[-1]
                registry.record(token, {"path": self.path,
                                        "ua": self.headers.get("User-Agent", "")})
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *a):  # silence
                return

        self._server = ThreadingHTTPServer((host, port), Handler)
        self.host, self.port = self._server.server_address[0], self._server.server_address[1]
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def callback_url(self, token: str) -> str:
        return f"{self.base_url}/oob/{token}"

    def was_hit(self, token: str) -> bool:
        return self.registry.was_hit(token)

    def hits(self, token: str) -> list[dict]:
        return self.registry.get(token)

    def start(self) -> "OOBListener":
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._server.shutdown()
        self._server.server_close()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()
