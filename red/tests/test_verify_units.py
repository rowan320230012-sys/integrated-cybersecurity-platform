"""Unit tests for the verification primitives (M04-02)."""

from types import SimpleNamespace

from redteam.verify.blind_sqli import boolean_inference, time_inference
from redteam.verify.oob_listener import OOBListener
from redteam.verify.xss_verify import StaticExecVerifier


def _resp(text, status=200):
    return SimpleNamespace(text=text, status=status)


def test_boolean_inference_detects_injection():
    proven, _ = boolean_inference(
        true_resp=_resp("<li>row</li>" * 3), false_resp=_resp(""),
        control_true_resp=_resp("same"), control_false_resp=_resp("same"),
    )
    assert proven


def test_boolean_inference_rejects_noise():
    # injected pair identical -> not injectable
    proven, _ = boolean_inference(_resp("x"), _resp("x"), _resp("a"), _resp("b" * 50))
    assert not proven


def test_time_inference():
    proven, _ = time_inference(baseline_ms=[40, 45, 50], delayed_ms=[1200, 1300, 1250])
    assert proven
    proven2, _ = time_inference(baseline_ms=[40, 45], delayed_ms=[60, 70])
    assert not proven2


def test_oob_listener_records_hits():
    with OOBListener() as oob:
        import urllib.request
        token = "tok123"
        urllib.request.urlopen(oob.callback_url(token), timeout=3).read()
        assert oob.was_hit(token)
        assert not oob.was_hit("never")


def test_static_xss_verifier_accepts_executable_and_rejects_escaped():
    v = StaticExecVerifier()
    payload = "<script>window.__redbeacon('bc1')</script>"
    good = f"<h2>Results: {payload}</h2>"
    assert v.verify(good, "bc1", "GET /x", payload).proven is True

    # escaped reflection must NOT be counted as XSS
    escaped = "<h2>Results: &lt;script&gt;window.__redbeacon('bc1')&lt;/script&gt;</h2>"
    assert v.verify(escaped, "bc1", "GET /x", payload).proven is False
