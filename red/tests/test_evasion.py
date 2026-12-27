"""E01-01 — the engine recognises WAF blocking and adapts (stretch)."""

from urllib.parse import urlencode

from redteam.agent.governor import RateGovernor
from redteam.agent.session import SessionMemory
from redteam.config import GovernorConfig
from redteam.evasion.waf_evasion import adapt_and_send
from redteam.transport.http_client import Transport
from lab.server import LabServer


def test_adapts_past_waf_signature():
    beacon = "bcEVADE"
    payload = f"<script>window.__redbeacon('{beacon}')</script>"
    with LabServer(waf=True) as lab:
        gov = RateGovernor(GovernorConfig(max_duplicate_payloads=3))
        mem = SessionMemory(run_id="evasion")
        t = Transport(run_id="evasion", governor=gov, memory=mem)

        def send(shaped):
            return t.get(f"{lab.base_url}/search?{urlencode({'q': shaped})}",
                         stage="exploitation", dedupe_payload=shaped)

        def is_success(r):
            return r.status == 200 and beacon in r.text and "<svg" in r.text.lower()

        result = adapt_and_send(send, payload, is_success=is_success)

    assert result.success, f"evasion failed; tried {result.encodings_tried}"
    # the FIRST attempt (identity <script>) must have been blocked (403)...
    assert result.attempts[0].blocked
    # ...and a later, different encoding/route must have succeeded.
    assert result.attempts[-1].encoding != "identity"


def test_gives_up_cleanly_when_nothing_works():
    # a target that blocks everything (status 403 always) must not loop forever
    from redteam.transport.http_client import HttpResult

    def always_blocked(shaped):
        return HttpResult(status=403, url="http://127.0.0.1/x", method="GET",
                          headers={}, text="blocked", elapsed_ms=1.0, waf_signal=True)

    res = adapt_and_send(always_blocked, "<script>x</script>",
                         is_success=lambda r: r.status == 200, max_backoffs=1,
                         sleep=lambda s: None)
    assert res.success is False
    assert "exhausted" in res.note
