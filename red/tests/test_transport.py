"""Transport enforces the allowlist and tags every request (M04-01 + M01-03)."""

import pytest

from redteam.agent.governor import RateGovernor
from redteam.agent.session import SessionMemory
from redteam.config import GovernorConfig
from redteam.safety.allowlist import AllowlistViolation
from redteam.transport.http_client import Transport
from redteam.transport.tagging import RUN_ID_HEADER, STAGE_HEADER
from lab.server import LabServer


def test_transport_blocks_external_targets():
    t = Transport(run_id="r1", governor=RateGovernor(GovernorConfig()))
    with pytest.raises(AllowlistViolation):
        t.get("http://example.com/")


def test_transport_hits_lab_and_tags_requests():
    mem = SessionMemory(run_id="r2")
    t = Transport(run_id="r2", governor=RateGovernor(GovernorConfig()), memory=mem)
    with LabServer() as lab:
        r = t.get(f"{lab.base_url}/", stage="recon")
    assert r.ok
    assert r.request_headers[RUN_ID_HEADER] == "r2"
    assert r.request_headers[STAGE_HEADER] == "recon"


def test_transport_duplicate_is_blocked_not_sent():
    mem = SessionMemory(run_id="r3")
    t = Transport(run_id="r3",
                  governor=RateGovernor(GovernorConfig(max_duplicate_payloads=0)), memory=mem)
    with LabServer() as lab:
        url = f"{lab.base_url}/search?q=same"
        r1 = t.get(url, stage="recon")
        r2 = t.get(url, stage="recon")   # identical -> governor refuses
    assert r1.ok
    assert r2.blocked is True
