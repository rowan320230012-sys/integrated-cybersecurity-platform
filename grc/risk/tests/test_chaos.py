"""Gate 3: a real server process that is disturbed, killed, or loses its database."""
import os
import socket
import subprocess
import sys
import threading
import time
from uuid import uuid4

import httpx
import pytest
from alembic import command
from sqlalchemy.engine import make_url

from grc.risk.app.config import RISK_ROOT
from grc.risk.app.ingestion.fixtures import load_finding

ROOT = RISK_ROOT.parents[1]
CISO = {"X-API-Key": "test-grc"}
HOOK = {"X-API-Key": "test-webhook"}


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Server:
    """The service as users run it: its own process and a real port."""

    def __init__(self, database: str, log):
        self.database, self.log, self.port = database, log, free_port()
        self.url = f"http://127.0.0.1:{self.port}"

    def start(self):
        self.process = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "grc.risk.app.main:app", "--port", str(self.port)],
            cwd=ROOT, env={**os.environ, "GRC_DATABASE_URL": self.database},
            stdout=self.log, stderr=subprocess.STDOUT)
        for _ in range(300):
            try:
                if httpx.get(f"{self.url}/health", timeout=2).status_code == 200:
                    return self
            except httpx.HTTPError:
                pass
            assert self.process.poll() is None, "the server stopped while starting"
            time.sleep(0.1)
        raise AssertionError("the server did not become healthy")

    def kill(self):
        self.process.kill()
        self.process.wait()


@pytest.fixture
def start_server(tmp_path, alembic_config):
    command.upgrade(alembic_config, "head")
    servers = []
    with open(tmp_path / "server.log", "w") as log:
        def start(database: str) -> Server:
            servers.append(Server(database, log))
            return servers[-1].start()
        yield start
        for server in servers:
            server.kill()


def finding() -> dict:
    return {**load_finding().model_dump(mode="json"), "finding_id": str(uuid4())}


def send(url: str, body: dict, timeout=30) -> httpx.Response:
    return httpx.post(f"{url}/webhooks/finding", json=body, headers=HOOK, timeout=timeout)


def new_risk(url: str) -> str:
    sample = finding()
    risk_id = httpx.post(f"{url}/api/v1/risks", headers=CISO, json={
        "asset_id": sample["asset_id"], "title": "Chaos", "description": "Synthetic",
        "stride": sample["stride"]}).json()["risk_id"]
    httpx.post(f"{url}/api/v1/risks/{risk_id}/recalculate", headers=CISO, json={
        "method": "nist_sp_800_30", "rationale": "Synthetic",
        "inputs": {"likelihood_of_initiation_or_occurrence": "moderate",
                   "likelihood_of_adverse_impact": "low", "impact": "high"}})
    return risk_id


def history(url: str, risk_id: str) -> list:
    return httpx.get(f"{url}/api/v1/risks/{risk_id}/history", headers=CISO,
                     params={"limit": 100}, timeout=30).json()


def test_chaos_script_passes(database, start_server):
    server = start_server(database)
    result = subprocess.run([sys.executable, "-m", "grc.risk.scripts.chaos", server.url],
                            cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.count("PASS") == 16


def test_killed_server_loses_and_doubles_nothing(database, start_server):
    server = start_server(database)
    risk_id = new_risk(server.url)
    events = [finding() for _ in range(20)]
    answered = []

    def deliver():
        for body in events:
            try:
                answered.append(send(server.url, body).status_code)
            except httpx.HTTPError:
                return

    sender = threading.Thread(target=deliver)
    sender.start()
    while len(answered) < 5 and sender.is_alive():
        time.sleep(0.001)
    server.kill()
    sender.join()
    assert 5 <= len(answered) < 20 and set(answered) == {201}

    server.start()
    kept = len(history(server.url, risk_id)) - 1
    assert kept in (len(answered), len(answered) + 1)  # one may be saved but not yet answered
    codes = [send(server.url, body).status_code for body in events]
    assert codes == [200] * kept + [201] * (20 - kept)
    assert len(history(server.url, risk_id)) == 21


class Proxy:
    """Stands between the service and PostgreSQL. It can freeze the traffic or cut it."""

    def __init__(self, target: tuple[str, int]):
        self.target, self.flowing, self.up, self.links = target, threading.Event(), True, []
        self.flowing.set()
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                near, _ = self.listener.accept()
            except OSError:
                return
            if not self.up:
                near.close()
                continue
            far = socket.create_connection(self.target)
            self.links += [near, far]
            for pair in ((near, far), (far, near)):
                threading.Thread(target=self.copy, args=pair, daemon=True).start()

    def copy(self, source, sink):
        try:
            while data := source.recv(65536):
                self.flowing.wait()
                sink.sendall(data)
        except OSError:
            pass
        for end in (source, sink):
            end.close()

    def cut(self):
        self.up = False
        for link in self.links:
            try:
                link.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


@pytest.fixture
def proxied(database, start_server):
    address = make_url(database)
    if address.get_backend_name() != "postgresql" or not address.port:
        pytest.skip("needs PostgreSQL on a TCP port")
    proxy = Proxy((address.host, address.port))
    url = address.set(host="127.0.0.1", port=proxy.port).render_as_string(hide_password=False)
    yield proxy, start_server(url)
    proxy.flowing.set()
    proxy.cut()
    proxy.listener.close()


def test_database_outage_gives_503_and_recovers(proxied):
    proxy, server = proxied
    risk_id, body = new_risk(server.url), finding()
    proxy.cut()
    assert send(server.url, body).status_code == 503
    assert httpx.get(f"{server.url}/health", timeout=30).status_code == 503
    proxy.up = True
    assert send(server.url, body).status_code == 201  # no restart needed
    assert len(history(server.url, risk_id)) == 2


def test_frozen_database_times_out_and_the_retry_counts_once(proxied):
    proxy, server = proxied
    risk_id, body = new_risk(server.url), finding()
    proxy.flowing.clear()
    for _ in range(2):  # M01 waits 3 seconds, then tries again later
        with pytest.raises(httpx.TimeoutException):
            send(server.url, body, timeout=3)
    proxy.flowing.set()
    assert send(server.url, body).status_code == 200  # the first try was saved after all
    assert len(history(server.url, risk_id)) == 2
