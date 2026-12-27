"""
Tests for the features added to close the M02 acceptance-criteria gaps:

  * M02-02  session fixation + insecure cookie flags
  * M02-02  time-based blind SQLi (verifier logic + wired into the SQLi module)
  * M02-05  OpenAPI / captured-traffic ingestion
  * M02-04  indirect prompt injection (stored-content / RAG variant)
  * M02-03  multi-step workflow skipping
  * interop GRC field-name compatibility export

Everything binds to 127.0.0.1 only (inside the hard-coded allowlist); no external network.
"""

import time
import uuid

import pytest

from redteam.agent.planner import RedEngine
from redteam.config import DEFAULT_ASSETS_FILE  # noqa: F401 (keeps config importable)
from redteam.inputs.api_spec import (ApiEndpoint, discover_from_response,
                                     load_api_spec, parse_har, parse_openapi)
from redteam.report.sarif import to_grc_contract_json_list
from redteam.verify.blind_sqli import time_inference
from lab.server import LabServer

RED_ROOT = __import__("pathlib").Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def run_result():
    engine = RedEngine()
    target = engine.choose_targets(reachable_only=True)[0].asset
    with LabServer() as lab:
        result = engine.run_against(target, override_base_url=lab.base_url)
    return result


# ---- M02-02 session fixation + insecure cookie -----------------------------
def test_session_fixation_detected(run_result):
    assert any(f.cwe == "CWE-384" for f in run_result.findings), \
        "session fixation (CWE-384) not detected"


def test_insecure_cookie_flags_detected(run_result):
    assert any(f.cwe == "CWE-1004" for f in run_result.findings), \
        "insecure session cookie (CWE-1004) not detected"


# ---- M02-02 time-based blind SQLi ------------------------------------------
def test_time_inference_requires_clean_separation():
    # overlapping samples -> not proven (guards against jitter false positives)
    assert not time_inference([100, 900], [200, 1500], min_delay_ms=400)[0]
    # cleanly separated, large gap -> proven
    ok, detail = time_inference([10, 15, 12], [900, 950, 1000], min_delay_ms=400)
    assert ok, detail


def test_sqli_includes_time_based_method(run_result):
    sqli = [f for f in run_result.findings if f.cwe == "CWE-89"]
    assert sqli, "no SQLi finding"
    assert any("time-based" in f.verification_method for f in sqli), \
        f"time-based not among methods: {[f.verification_method for f in sqli]}"


def test_lab_time_sink_is_really_slower():
    import requests
    with LabServer() as lab:
        def t(q):
            a = time.perf_counter()
            requests.get(lab.base_url + "/orders/search", params={"q": q})
            return (time.perf_counter() - a) * 1000
        baseline = t("coffee")
        heavy = t("coffee%' AND 1=(WITH RECURSIVE c(x) AS "
                  "(SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<4000000) "
                  "SELECT count(*) FROM c) -- ")
        assert heavy > baseline + 300, f"baseline={baseline:.0f}ms heavy={heavy:.0f}ms"


# ---- M02-05 OpenAPI / traffic ingestion ------------------------------------
def test_parse_openapi_minimal():
    doc = {"openapi": "3.0.3", "paths": {
        "/api/orders/{id}": {"get": {"tags": ["orders"],
                                     "parameters": [{"name": "id", "in": "path"}]}}}}
    eps = parse_openapi(doc)
    assert len(eps) == 1
    ep = eps[0]
    assert ep.method == "GET" and ep.is_templated and "id" in ep.params
    assert ep.concrete(2) == "/api/orders/2"


def test_parse_har_templates_numeric_ids():
    doc = {"log": {"entries": [
        {"request": {"method": "GET", "url": "http://127.0.0.1/api/orders/2"}},
        {"request": {"method": "GET", "url": "http://127.0.0.1/api/orders/9"}},
    ]}}
    eps = parse_har(doc)
    # both collapse to the same templated resource -> de-duplicated to one
    assert eps == [ApiEndpoint("GET", "/api/orders/{id}")]


def test_load_api_spec_har_fixture():
    eps = load_api_spec(RED_ROOT / "fixtures" / "mobile_traffic.har.json")
    paths = {e.path for e in eps}
    assert "/api/orders/{id}" in paths and "/api/debug" in paths


def test_discover_from_non_json_is_empty():
    assert discover_from_response("<html>not a spec</html>") == []


def test_api_surface_recorded_in_memory(run_result):
    urls = [e.url for e in run_result.memory.discovered_endpoints]
    assert any("/api/orders/{id}" in u for u in urls), \
        f"spec endpoints not recorded: {urls}"


# ---- M02-04 indirect prompt injection --------------------------------------
def test_indirect_prompt_injection_detected(run_result):
    indirect = [f for f in run_result.findings
                if f.cwe == "CWE-1427" and "ndirect" in f.title]
    assert indirect, "indirect prompt injection not detected"


# ---- M02-03 workflow skipping ----------------------------------------------
def test_workflow_skipping_detected(run_result):
    assert any(f.cwe == "CWE-841" for f in run_result.findings), \
        "multi-step workflow skipping (CWE-841) not detected"


# ---- interop GRC alias export ----------------------------------------------
def test_grc_contract_uses_handout_field_names(run_result):
    rows = to_grc_contract_json_list(run_result.findings)
    assert rows
    required = {"finding_id", "exercise_run_id", "target_asset", "cwe_id",
                "stride_category", "mitre_technique_id", "cvss_vector",
                "exploit_status", "verified_poc", "chain_steps"}
    for row in rows:
        assert required.issubset(row.keys()), f"missing: {required - set(row.keys())}"
        assert row["exploit_status"] == "verified"
        uuid.UUID(row["finding_id"])


def test_everything_still_verified(run_result):
    assert run_result.rejected == [] or all("not" in r["reason"].lower()
                                            for r in run_result.rejected)
    assert all(f.verified for f in run_result.findings)
