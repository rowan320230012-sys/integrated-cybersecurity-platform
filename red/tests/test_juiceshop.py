"""
Tests for the OWASP Juice Shop adapter (JuiceShopModule), against a local mock that
reproduces Juice Shop's documented vulnerable responses. Proves the adapter fires on the
real signals and — on a benign server — reports nothing (no hallucination).
"""
import uuid

import pytest

from redteam.agent.planner import RedEngine
from redteam.attacks.juiceshop import JuiceShopModule
from redteam.inputs.asset_loader import Asset
from lab.juiceshop_mock import JuiceShopMock
from lab.server import LabServer


def _asset(url: str) -> Asset:
    return Asset(asset_id=str(uuid.uuid4()), hostname="juice-shop", type="web_app",
                 criticality_tier=2, ip_or_url=url, applicable_standards=("OWASP-TOP-10",))


@pytest.fixture(scope="module")
def mock_findings():
    with JuiceShopMock() as js:
        res = RedEngine().run_against(_asset(js.base_url), override_base_url=js.base_url,
                                      modules=[JuiceShopModule()])
    return res


def test_sqli_login_bypass_detected(mock_findings):
    assert any(f.cwe == "CWE-89" and "login" in f.title for f in mock_findings.findings)


def test_search_sqli_detected(mock_findings):
    assert any(f.cwe == "CWE-89" and "search" in f.title for f in mock_findings.findings)


def test_info_disclosure_detected(mock_findings):
    cwes = {f.cwe for f in mock_findings.findings}
    assert "CWE-548" in cwes and "CWE-200" in cwes


def test_bola_chain_detected(mock_findings):
    chains = mock_findings.chains
    assert chains, "expected a SQLi-login -> BOLA chain"
    assert any(f.cwe == "CWE-639" and len(f.chain_steps) == 2 for f in chains)


def test_all_findings_are_verified(mock_findings):
    assert mock_findings.findings
    assert all(f.verified for f in mock_findings.findings)


def test_no_false_positives_on_non_juiceshop_server():
    # Point the Juice Shop adapter at the PayLite lab (different app): it must find nothing,
    # because every probe is verified against Juice-Shop-specific responses.
    with LabServer() as lab:
        res = RedEngine().run_against(_asset(lab.base_url), override_base_url=lab.base_url,
                                      modules=[JuiceShopModule()])
    assert res.findings == []
