"""Blue tests run offline: any attempt to open a connection fails the test.

Tests marked allow_loopback may connect to 127.0.0.1, for the lab shop of the virtual patch.
"""
import socket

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
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
