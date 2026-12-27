"""
Tests for M04-01 (the hard-coded allowlist) — the most important safety control.
These prove that out-of-scope targets are blocked BEFORE any connection, with no network.
"""

import socket

import pytest

from redteam.safety.allowlist import (
    AllowlistViolation,
    assert_url_allowed,
    check_host,
)


# ----- things that MUST be allowed (the lab) -------------------------------
@pytest.mark.parametrize("url", [
    "http://127.0.0.1:3000/",
    "http://localhost:8000/login",
    "http://[::1]:5000/",
    "http://10.10.0.11:3000/#/",      # web-portal-01
    "http://10.10.1.12:8000/pay",     # payments-api-01
    "http://web-portal-01:3000/",     # lab static host -> 10.10.0.11
])
def test_lab_targets_allowed(url):
    decision = assert_url_allowed(url)      # must NOT raise
    assert decision.allowed


# ----- things that MUST be blocked (everything else) -----------------------
@pytest.mark.parametrize("url", [
    "http://example.com/",
    "https://8.8.8.8/",
    "http://ejust.edu.eg/",
    "http://169.254.169.254/latest/meta-data/",   # cloud metadata — classic SSRF target
    "http://192.168.1.10/",                        # home LAN, not the lab subnet
    "http://11.10.0.11/",                          # one octet off the lab subnet
])
def test_external_targets_blocked(url):
    with pytest.raises(AllowlistViolation):
        assert_url_allowed(url)


def test_fail_closed_on_unresolvable_host():
    d = check_host("this-name-does-not-resolve.invalid")
    assert d.allowed is False
    assert "could not be resolved" in d.reason


def test_dns_rebinding_blocked(monkeypatch):
    """A hostname that RESOLVES to a public IP must be blocked even though the name is
    arbitrary — we check the resolved IP, not the text (anti DNS-rebinding)."""
    def fake_getaddrinfo(host, *a, **k):
        return [(socket.AF_INET, None, None, "", ("203.0.113.5", 0))]
    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    d = check_host("sneaky.lab.internal")
    assert d.allowed is False
    assert "203.0.113.5" in d.reason


def test_localhost_resolving_to_loopback_allowed(monkeypatch):
    def fake_getaddrinfo(host, *a, **k):
        return [(socket.AF_INET, None, None, "", ("127.0.0.1", 0))]
    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    d = check_host("localhost")
    assert d.allowed is True
