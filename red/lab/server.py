"""
Run the PayLite lab app on a loopback port in a background thread. Used by the demo and
by the offline test-suite (no external network: 127.0.0.1 only, inside the allowlist).
"""

from __future__ import annotations

import threading

from werkzeug.serving import make_server

from .vuln_app.app import create_app


class LabServer:
    def __init__(self, host: str = "127.0.0.1", port: int = 0, waf: bool = False):
        self.app = create_app(waf=waf)
        self._srv = make_server(host, port, self.app, threaded=True)
        self.host, self.port = self._srv.server_address[0], self._srv.server_address[1]
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> "LabServer":
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._srv.shutdown()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()
