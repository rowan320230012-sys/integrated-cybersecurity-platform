"""Tests for M03-02 — response context inspector."""

from redteam.agent.context_inspector import SinkContext, inspect, looks_like_sql_error


def test_html_text_context():
    body = "<h2>Results for: MARKER123</h2>"
    r = inspect(body, "MARKER123")
    assert r[0].context == SinkContext.HTML_TEXT


def test_double_quoted_attribute_context():
    body = '<input value="MARKER123">'
    r = inspect(body, "MARKER123")
    assert r[0].context == SinkContext.HTML_ATTR_DOUBLE


def test_inline_js_string_context():
    body = '<script>var x = "MARKER123";</script>'
    r = inspect(body, "MARKER123")
    assert r[0].context == SinkContext.INLINE_JS_STRING


def test_not_reflected():
    r = inspect("<p>nothing here</p>", "MARKER123")
    assert r[0].context == SinkContext.NOT_REFLECTED


def test_sql_error_detection():
    ok, sig = looks_like_sql_error("near \"'\": syntax error")
    assert ok
    ok2, _ = looks_like_sql_error("totally fine page")
    assert not ok2
