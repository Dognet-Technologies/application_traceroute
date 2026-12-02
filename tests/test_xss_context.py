"""Tests for context-aware XSS detection (core.detection.xss_context).

Fixtures mirror the injection contexts exposed by Google's Firing Range
(https://public-firing-range.appspot.com/): reflected XSS in HTML body,
HTML comment, tag name, quoted/unquoted/attribute-name attribute contexts,
URL sinks, JS string/block/comment contexts, and CSS. Each context is tested
two ways:

  * a VULNERABLE response (the structural char survives unescaped) -> confirmed
  * an ESCAPED response (correct output encoding) -> NOT confirmed (no FP)

The escaped cases are the false-positive guard: they prove confirmation needs
breakout, not mere reflection.

Plain-assert based: runs under pytest and standalone via
``python -m tests.test_xss_context``.
"""

import html as _html

from core.detection.xss_context import (
    XSSContext,
    classify,
    breakout_payloads,
    confirm_breakout,
    probe_and_confirm_xss,
)

MARK = "zqxjprobe"   # step-1 probe marker (alnum, survives all escaping)
INNER = "k7v3x"      # step-3/4 unique breakout marker


# --------------------------------------------------------------------------- #
# classify(): the marker lands in the expected context
# --------------------------------------------------------------------------- #

def _only(marker, page):
    refs = classify(marker, page)
    assert refs, f"marker not found in: {page!r}"
    return refs[0].context, refs[0]


def test_classify_html_body():
    ctx, _ = _only(MARK, f"<div>hello {MARK} world</div>")
    assert ctx == XSSContext.HTML_BODY


def test_classify_html_comment():
    ctx, _ = _only(MARK, f"<!-- note: {MARK} -->")
    assert ctx == XSSContext.HTML_COMMENT


def test_classify_tag_name():
    ctx, _ = _only(MARK, f"<{MARK}>")
    assert ctx == XSSContext.TAG_NAME


def test_classify_attribute_double_quoted():
    ctx, ref = _only(MARK, f'<input value="{MARK}">')
    assert ctx == XSSContext.ATTR_DOUBLE
    assert ref.quote == '"'


def test_classify_attribute_single_quoted():
    ctx, ref = _only(MARK, f"<input value='{MARK}'>")
    assert ctx == XSSContext.ATTR_SINGLE
    assert ref.quote == "'"


def test_classify_attribute_unquoted():
    ctx, _ = _only(MARK, f"<input value={MARK} readonly>")
    assert ctx == XSSContext.ATTR_UNQUOTED


def test_classify_attribute_name():
    ctx, _ = _only(MARK, f"<input type=text {MARK}=irrelevant>")
    assert ctx == XSSContext.ATTR_NAME


def test_classify_uri_attr_href():
    ctx, ref = _only(MARK, f'<a href="{MARK}">link</a>')
    assert ctx == XSSContext.URI_ATTR
    assert ref.attribute == "href"


def test_classify_js_string_double():
    ctx, ref = _only(MARK, f'<script>var x = "{MARK}";</script>')
    assert ctx == XSSContext.JS_STRING_DOUBLE
    assert ref.quote == '"'


def test_classify_js_string_single():
    ctx, ref = _only(MARK, f"<script>var x = '{MARK}';</script>")
    assert ctx == XSSContext.JS_STRING_SINGLE
    assert ref.quote == "'"


def test_classify_js_block_assignment():
    ctx, _ = _only(MARK, f"<script>var x = {MARK};</script>")
    assert ctx == XSSContext.JS_BLOCK


def test_classify_js_block_comment():
    ctx, _ = _only(MARK, f"<script>/* {MARK} */ foo();</script>")
    assert ctx == XSSContext.JS_COMMENT_BLOCK


def test_classify_js_line_comment():
    ctx, _ = _only(MARK, f"<script>foo(); // {MARK}\n bar();</script>")
    assert ctx == XSSContext.JS_COMMENT_LINE


def test_classify_css_style_block():
    ctx, _ = _only(MARK, f"<style>body {{ color: {MARK}; }}</style>")
    assert ctx == XSSContext.CSS


def test_classify_closed_script_does_not_leak_into_body():
    # A <script> that is already closed must not swallow later body text.
    page = f"<script>var a=1;</script><div>{MARK}</div>"
    ctx, _ = _only(MARK, page)
    assert ctx == XSSContext.HTML_BODY


def test_classify_finds_multiple_reflections():
    page = f"<div>{MARK}</div><input value=\"{MARK}\">"
    refs = classify(MARK, page)
    assert len(refs) == 2
    assert refs[0].context == XSSContext.HTML_BODY
    assert refs[1].context == XSSContext.ATTR_DOUBLE


# --------------------------------------------------------------------------- #
# confirm_breakout(): VULNERABLE responses are confirmed
# --------------------------------------------------------------------------- #

def _confirm_in(context, raw_reflection, quote=""):
    """Build a response where the breakout payload reflected RAW, then confirm."""
    payload = breakout_payloads(context, INNER, quote=quote)[0]
    page = raw_reflection.format(p=payload)
    return confirm_breakout(context, INNER, page, quote=quote)


def test_confirm_body_breakout():
    c = _confirm_in(XSSContext.HTML_BODY, "<div>{p}</div>")
    assert c.confirmed and c.confidence >= 85


def test_confirm_comment_breakout():
    c = _confirm_in(XSSContext.HTML_COMMENT, "<!-- {p} -->")
    assert c.confirmed


def test_confirm_attr_double_breakout():
    c = _confirm_in(XSSContext.ATTR_DOUBLE, '<input value="{p}">', quote='"')
    assert c.confirmed and c.confidence >= 85


def test_confirm_attr_single_breakout():
    c = _confirm_in(XSSContext.ATTR_SINGLE, "<input value='{p}'>", quote="'")
    assert c.confirmed


def test_confirm_attr_unquoted_breakout():
    c = _confirm_in(XSSContext.ATTR_UNQUOTED, "<input value={p} x>")
    assert c.confirmed


def test_confirm_css_breakout():
    c = _confirm_in(XSSContext.CSS, "<style>a{{color:{p}}}</style>")
    assert c.confirmed


def test_confirm_uri_attr_javascript_scheme():
    payload = breakout_payloads(XSSContext.URI_ATTR, INNER, quote='"')[0]
    page = f'<a href="{payload}">x</a>'
    c = confirm_breakout(XSSContext.URI_ATTR, INNER, page, quote='"')
    assert c.confirmed


def test_confirm_attr_double_event_handler_when_angles_escaped():
    # App escapes < > but NOT the quote -> the tag can't materialise, but we
    # can close the quote and inject a new attribute (the " onX= vector).
    # This is the firing range *_raw_escaped_alt_symbols case.
    payload = breakout_payloads(XSSContext.ATTR_DOUBLE, INNER, quote='"')[1]
    reflected = payload.replace('<', '&lt;').replace('>', '&gt;')  # angles escaped only
    page = f'<input value="{reflected}">'
    c = confirm_breakout(XSSContext.ATTR_DOUBLE, INNER, page, quote='"')
    assert c.confirmed and c.confidence >= 85


def test_no_fp_attr_double_event_handler_when_quote_escaped():
    # Quote HTML-escaped too -> attribute injection must NOT confirm.
    payload = breakout_payloads(XSSContext.ATTR_DOUBLE, INNER, quote='"')[1]
    page = f'<input value="{_html.escape(payload, quote=True)}">'
    c = confirm_breakout(XSSContext.ATTR_DOUBLE, INNER, page, quote='"')
    assert not c.confirmed


def test_confirm_js_string_double_breakout():
    c = _confirm_in(XSSContext.JS_STRING_DOUBLE, '<script>var x="{p}";</script>', quote='"')
    assert c.confirmed and c.confidence >= 80


def test_confirm_js_string_single_breakout():
    c = _confirm_in(XSSContext.JS_STRING_SINGLE, "<script>var x='{p}';</script>", quote="'")
    assert c.confirmed


def test_confirm_js_block_comment_breakout():
    c = _confirm_in(XSSContext.JS_COMMENT_BLOCK, "<script>/*{p}*/</script>")
    assert c.confirmed


# --------------------------------------------------------------------------- #
# confirm_breakout(): ESCAPED responses are NOT confirmed (false-positive guard)
# --------------------------------------------------------------------------- #

def test_no_fp_body_html_escaped():
    payload = breakout_payloads(XSSContext.HTML_BODY, INNER)[0]
    page = f"<div>{_html.escape(payload)}</div>"   # &lt;k7v3x&gt;
    c = confirm_breakout(XSSContext.HTML_BODY, INNER, page)
    assert not c.confirmed


def test_no_fp_attr_double_quote_escaped():
    # App HTML-escapes the quote (&quot;) -> cannot break out of the attribute.
    payload = breakout_payloads(XSSContext.ATTR_DOUBLE, INNER, quote='"')[0]
    page = f'<input value="{_html.escape(payload, quote=True)}">'
    c = confirm_breakout(XSSContext.ATTR_DOUBLE, INNER, page, quote='"')
    assert not c.confirmed


def test_no_fp_js_string_double_quote_backslash_escaped():
    # App backslash-escapes the quote (\") -> string not terminated.
    payload = breakout_payloads(XSSContext.JS_STRING_DOUBLE, INNER, quote='"')[0]
    escaped = payload.replace('"', '\\"')
    page = f'<script>var x="pre{escaped}post";</script>'
    c = confirm_breakout(XSSContext.JS_STRING_DOUBLE, INNER, page, quote='"')
    assert not c.confirmed


def test_no_fp_js_string_double_entity_escaped():
    # Numeric-entity encoding of the quote (the testfire &#34; trick).
    payload = breakout_payloads(XSSContext.JS_STRING_DOUBLE, INNER, quote='"')[0]
    page = f'<script>var x="{payload.replace(chr(34), "&#34;")}";</script>'
    c = confirm_breakout(XSSContext.JS_STRING_DOUBLE, INNER, page, quote='"')
    assert not c.confirmed


def test_no_fp_marker_reflected_but_no_breakout_char():
    # Inner marker echoes in body but the tag never materialises (all escaped).
    page = f"<div>you said {INNER} indeed</div>"
    c = confirm_breakout(XSSContext.HTML_BODY, INNER, page)
    assert not c.confirmed


def test_no_fp_css_style_closed_escaped():
    payload = breakout_payloads(XSSContext.CSS, INNER)[0]
    page = f"<style>a{{color:{_html.escape(payload)}}}</style>"
    c = confirm_breakout(XSSContext.CSS, INNER, page)
    assert not c.confirmed


# --------------------------------------------------------------------------- #
# payloads are context-shaped
# --------------------------------------------------------------------------- #

def test_payload_body_is_bare_tag():
    assert breakout_payloads(XSSContext.HTML_BODY, INNER) == [f"<{INNER}>"]


def test_payload_attr_double_closes_quote():
    assert breakout_payloads(XSSContext.ATTR_DOUBLE, INNER, quote='"')[0].startswith('">')


def test_payload_js_single_uses_single_quote():
    p = breakout_payloads(XSSContext.JS_STRING_SINGLE, INNER, quote="'")[0]
    assert p.startswith("'") and p.endswith("'")


# --------------------------------------------------------------------------- #
# probe_and_confirm_xss(): end-to-end against simulated apps
# --------------------------------------------------------------------------- #

def _app(render):
    """Build an inject(value)->response callable from a render(value) template."""
    return lambda value: render(value)


def test_driver_confirms_body_context_app():
    # A naive app that reflects the parameter straight into the body.
    finding = probe_and_confirm_xss(_app(lambda v: f"<html><body>Results for {v}</body></html>"))
    assert finding is not None
    assert finding.context == XSSContext.HTML_BODY
    assert finding.confidence >= 85


def test_driver_confirms_attribute_context_app():
    finding = probe_and_confirm_xss(_app(lambda v: f'<input type="text" value="{v}">'))
    assert finding is not None
    assert finding.context == XSSContext.ATTR_DOUBLE


def test_driver_confirms_js_string_context_app():
    finding = probe_and_confirm_xss(
        _app(lambda v: f'<script>var q = "{v}"; search(q);</script>'))
    assert finding is not None
    assert finding.context == XSSContext.JS_STRING_DOUBLE


def test_driver_confirms_attribute_injection_when_angles_escaped():
    # App reflects into an attribute, escapes < > but leaves the quote raw.
    # The tag payload fails; the attribute-injection payload confirms.
    def render(v):
        esc = v.replace('<', '&lt;').replace('>', '&gt;')
        return f'<input type="text" value="{esc}">'
    finding = probe_and_confirm_xss(_app(render))
    assert finding is not None
    assert finding.context == XSSContext.ATTR_DOUBLE
    assert finding.confidence >= 85


def test_driver_no_fp_against_html_escaping_app():
    # Correct output encoding everywhere -> NO finding.
    finding = probe_and_confirm_xss(_app(lambda v: f"<body>{_html.escape(v)}</body>"))
    assert finding is None


def test_driver_no_fp_against_attribute_escaping_app():
    finding = probe_and_confirm_xss(
        _app(lambda v: f'<input value="{_html.escape(v, quote=True)}">'))
    assert finding is None


def test_driver_no_fp_when_parameter_not_reflected():
    finding = probe_and_confirm_xss(_app(lambda v: "<body>static page, no echo</body>"))
    assert finding is None


def test_driver_handles_request_failure():
    finding = probe_and_confirm_xss(_app(lambda v: None))
    assert finding is None


def test_driver_reports_contexts_seen():
    finding = probe_and_confirm_xss(
        _app(lambda v: f'<div>{v}</div><input value="{v}">'))
    assert finding is not None
    assert "html_body" in finding.contexts_seen


if __name__ == "__main__":
    import sys
    mod = sys.modules[__name__]
    tests = [getattr(mod, n) for n in dir(mod) if n.startswith("test_")]
    failures = 0
    for t in tests:
        try:
            t()
        except AssertionError as e:
            failures += 1
            print(f"FAIL {t.__name__}: {e}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    sys.exit(1 if failures else 0)
