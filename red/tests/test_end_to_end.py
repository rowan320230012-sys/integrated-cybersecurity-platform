"""
End-to-end: run the whole engine against the bundled lab (loopback, network off) and
assert it finds, PROVES, chains, and exports — the "Definition of done".
"""

import json
import uuid

import pytest

from redteam.agent.planner import RedEngine
from redteam.report.sarif import to_sarif, to_contract_json_list
from lab.server import LabServer


@pytest.fixture(scope="module")
def run_result():
    engine = RedEngine()
    target = engine.choose_targets(reachable_only=True)[0].asset
    with LabServer() as lab:
        result = engine.run_against(target, override_base_url=lab.base_url)
    return result


def test_finds_multiple_verified_vulns(run_result):
    assert len(run_result.findings) >= 8, \
        f"expected many findings, got {len(run_result.findings)}"
    # EVERY exported finding is verified (anti-hallucination invariant)
    assert all(f.verified for f in run_result.findings)


def test_covers_several_domains(run_result):
    cwes = {f.cwe for f in run_result.findings}
    # web (XSS/SQLi/SSRF), access control (IDOR/privesc), LLM, API/JWT
    for expected in ("CWE-79", "CWE-89", "CWE-918", "CWE-639", "CWE-287"):
        assert expected in cwes, f"missing {expected}; got {sorted(cwes)}"


def test_has_a_multistep_chain(run_result):
    chains = run_result.chains
    assert chains, "no multi-step chain produced (M03-03 is mandatory)"
    assert any(len(c.chain_steps) >= 2 for c in chains)


def test_prompt_injection_secret_captured(run_result):
    secrets = run_result.memory.extracted_secrets
    assert "support_bot_system_prompt_secret" in secrets


def test_sarif_is_wellformed(run_result):
    sarif = to_sarif(run_result.findings)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"]
    # a chained finding carries a codeFlow (the step sequence)
    assert any("codeFlows" in r for r in sarif["runs"][0]["results"])
    # round-trips as JSON
    json.dumps(sarif)


def test_contract_json_matches_m01_fields(run_result):
    rows = to_contract_json_list(run_result.findings)
    required = {"finding_id", "exercise_run_id", "asset_id", "title", "description", "poc",
                "cwe", "stride", "mitre_attack_id", "cvss_vector", "cvss_score", "severity",
                "verified", "verification_method", "chain_steps", "detected_at"}
    for row in rows:
        assert required.issubset(row.keys())
        uuid.UUID(row["finding_id"])
        assert row["verified"] is True
