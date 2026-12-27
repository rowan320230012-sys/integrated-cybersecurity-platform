"""Blue tests run offline: any attempt to open a connection fails the test.

Tests marked allow_loopback may connect to 127.0.0.1, for the lab shop of the virtual patch.
"""
import socket
import threading

import pytest


def pytest_configure(config):
    config.addinivalue_line("markers", "allow_loopback: the test may connect to 127.0.0.1")


@pytest.fixture(autouse=True)
def no_network(monkeypatch, request):
    connect = socket.socket.connect

    def refuse(*args, **kwargs):
        raise AssertionError("Blue tests must not use the network")

    if request.node.get_closest_marker("allow_loopback"):
        def only_loopback(self, address):
            return connect(self, address) if address[0] == "127.0.0.1" else refuse()

        monkeypatch.setattr(socket.socket, "connect", only_loopback)
        return

    # On Windows, Python itself builds a socket pair by connecting to 127.0.0.1; the web tests need one.
    pair, inside = socket.socketpair, threading.local()

    def socketpair(*args, **kwargs):
        inside.pair = True
        try:
            return pair(*args, **kwargs)
        finally:
            inside.pair = False

    monkeypatch.setattr(socket, "socketpair", socketpair)
    monkeypatch.setattr(socket.socket, "connect", lambda self, address: connect(self, address)
                        if getattr(inside, "pair", False) else refuse())
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
