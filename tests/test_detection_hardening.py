"""
Regression tests for the cross-verifier hardening PR (tier 🔴):

Covers FP families #76, #82, #84, #85, #86, #89 — all variants of the SAME
root-cause pattern: *an indicator derivable from the payload / a bare non-
specific word confirms execution without baseline-strip or escape-check*.

Plain-assert style: runs under pytest and standalone via
``python -m tests.test_detection_hardening``.

Live evidence for each case is recorded in the matching GitHub issue.
"""

import requests
from requests.structures import CaseInsensitiveDict

from core.vulnerability_verifier import VulnerabilityVerifier


# ---------------------------------------------------------------------------- #
# Fake response helper (no network)                                             #
# ---------------------------------------------------------------------------- #

def _resp(status, body='', headers=None):
    r = requests.models.Response()
    r.status_code = status
    r.headers = CaseInsensitiveDict(headers or {})
    r._content = body.encode()
    r.request = None
    return r


# ============================================================================ #
# #85 — SSRFAnalyzer must not confirm on a reflected payload nor on a bare word #
# ============================================================================ #

_V = VulnerabilityVerifier(enable_learning=False)


def test_ssrf_reflected_localhost_payload_is_not_confirmed():
    """Payload http://127.0.0.1/ is echoed in a hidden input / form action.
    The SSRFAnalyzer's `127\\.0\\.0\\.1|localhost|::1` indicator must NOT match
    the reflection of its own payload. Live FP on WordPress/WooCommerce."""
    payload = "http://127.0.0.1/"
    page = (
        '<form action="/ricerca"><input type="hidden" '
        f'name="wc_ajax_url" value="{payload}"></form>'
    )
    baseline = '<form action="/ricerca"><input name="wc_ajax_url" value=""></form>'
    r = _V.verify('ssrf', payload, page, 200, baseline_response=baseline)
    assert r.is_vulnerable is False, r.evidence


def test_ssrf_reflected_localhost_alt_encoding_is_not_confirmed():
    """Same trap on [::1] / 0.0.0.0 / 127.1 shapes — all localhost variants."""
    for payload in ("http://[::1]/", "http://0.0.0.0/", "http://127.1/", "http://localhost/"):
        page = f'<a href="{payload}">retry</a>'
        baseline = '<a href="">retry</a>'
        r = _V.verify('ssrf', payload, page, 200, baseline_response=baseline)
        assert r.is_vulnerable is False, (payload, r.evidence)


def test_ssrf_bare_memcached_word_in_body_is_not_confirmed():
    """`memcached` appears nude in WP cache-plugin copy (W3TC, LiteSpeed).
    The regex `memcached|STAT\\s+pid\\s+\\d+` must not fire on the bare word
    alone — require a non-ambiguous service banner form."""
    payload = "http://127.0.0.1:11211/"
    page = (
        '<p>Cache: memcached support enabled via W3 Total Cache plugin.</p>'
        '<p>Configure your memcached server at Settings → Performance.</p>'
    )
    baseline = (
        '<p>Cache: memcached support enabled via W3 Total Cache plugin.</p>'
        '<p>Configure your memcached server at Settings → Performance.</p>'
    )
    r = _V.verify('ssrf', payload, page, 200, baseline_response=baseline)
    assert r.is_vulnerable is False, r.evidence


def test_ssrf_bare_redis_version_word_is_not_confirmed():
    """`redis_version` as text in docs/UI is not a leaked INFO banner."""
    payload = "http://127.0.0.1:6379/"
    page = '<p>This plugin supports redis_version 5+ (connected_clients shown).</p>'
    baseline = page
    r = _V.verify('ssrf', payload, page, 200, baseline_response=baseline)
    assert r.is_vulnerable is False, r.evidence


def test_ssrf_real_memcached_banner_is_confirmed():
    """A real memcached STAT output leaked via SSRF must still confirm.
    `STAT pid N\\r\\n` is the unambiguous memcached response shape."""
    payload = "http://127.0.0.1:11211/stats"
    page = "STAT pid 12345\r\nSTAT uptime 998877\r\nSTAT version 1.6.9\r\nEND\r\n"
    baseline = "<html>home</html>"
    r = _V.verify('ssrf', payload, page, 200, baseline_response=baseline)
    assert r.is_vulnerable is True, r.evidence


def test_ssrf_real_cloud_metadata_is_confirmed():
    """169.254.169.254 AWS metadata leak — classic positive, must survive."""
    payload = "http://169.254.169.254/latest/meta-data/"
    page = "ami-id\nami-launch-index\ninstance-id\nsecurity-groups\n"
    baseline = "<html>home</html>"
    r = _V.verify('ssrf', payload, page, 200, baseline_response=baseline)
    assert r.is_vulnerable is True, r.evidence


# ============================================================================ #
# #84 — XSS reflected into RCDATA (textarea/title/noscript/xmp) is INERT        #
# ============================================================================ #

from core.detection.xss_context import classify, confirm_breakout, XSSContext


def test_xss_rcdata_textarea_reflection_is_not_confirmed():
    """<textarea> is RCDATA: a reflected <marker> tag inside is literal text,
    not a DOM node. Breakout requires </textarea> to survive unescaped."""
    marker = "zzxssmrk9173"
    page = f'<form><textarea name="desc">PRE {marker} POST</textarea></form>'
    reflections = classify(marker, page)
    assert len(reflections) == 1
    ref = reflections[0]
    # Expected: a dedicated RCDATA context (not HTML_BODY) so breakout tests
    # for </textarea>, not just <marker>.
    assert ref.context != XSSContext.HTML_BODY, (
        "RCDATA reflection must not be classified as HTML_BODY "
        f"(got {ref.context})"
    )
    conf = confirm_breakout(ref.context, marker, page, quote=ref.quote)
    assert conf.confirmed is False, conf.evidence


def test_xss_rcdata_title_reflection_is_not_confirmed():
    marker = "zzxssmrk9174"
    page = f'<head><title>Search: {marker}</title></head>'
    reflections = classify(marker, page)
    assert len(reflections) == 1
    ref = reflections[0]
    assert ref.context != XSSContext.HTML_BODY, (
        f"<title> reflection classified as {ref.context}"
    )
    conf = confirm_breakout(ref.context, marker, page, quote=ref.quote)
    assert conf.confirmed is False, conf.evidence


def test_xss_rcdata_noscript_reflection_is_not_confirmed():
    marker = "zzxssmrk9175"
    page = f'<noscript>JS off: {marker}</noscript>'
    reflections = classify(marker, page)
    assert len(reflections) == 1
    assert reflections[0].context != XSSContext.HTML_BODY


def test_xss_rcdata_textarea_breakout_tag_confirms():
    """Breaking out of textarea DOES require </textarea> raw. If the probe
    `</textarea><marker>` lands and the close-tag survived unescaped, confirm.
    Keeps the real-XSS positive path for RCDATA alive."""
    marker = "zzxssmrk9176"
    # Attack body: the app reflected the breakout payload raw — </textarea>
    # and the follow-up tag are both there.
    page = f'<form><textarea>NORMAL</textarea><{marker}></form>'
    conf = confirm_breakout(XSSContext.RCDATA, marker, page)
    assert conf.confirmed is True, conf.evidence


def test_xss_rcdata_only_marker_no_close_tag_does_not_confirm():
    """Mere reflection of `<marker>` inside textarea, without </textarea>
    surviving, is NOT confirmation."""
    marker = "zzxssmrk9177"
    page = f'<form><textarea>PRE <{marker}> POST</textarea></form>'
    conf = confirm_breakout(XSSContext.RCDATA, marker, page)
    assert conf.confirmed is False, conf.evidence


# ============================================================================ #
# #89 — XSSVerifier must not confirm on a payload reflected HTML-ENCODED        #
# ============================================================================ #

def test_xss_payload_encoded_lt_gt_is_not_confirmed():
    """WordPress `esc_attr()` escapes < > to &lt; &gt;. The payload
    <img src=x onerror=alert(1)> is NOT executable but the substring
    `onerror=alert(1)` is still in the body. CHECK 3 (anti-encoded) must
    GATE the substring checks, not come after."""
    payload = "<img src=x onerror=alert(1)>"
    # Value attribute, both < and > escaped (typical WP search re-populate).
    page = ('<input type="search" name="q" '
            'value="&lt;img src=x onerror=alert(1)&gt;">')
    baseline = '<input type="search" name="q" value="">'
    r = _V.verify('xss', payload, page, 200, baseline_response=baseline)
    assert r.is_vulnerable is False, r.evidence


def test_xss_payload_encoded_svg_is_not_confirmed():
    payload = "<svg onload=alert(1)>"
    page = '<title>Search: &lt;svg onload=alert(1)&gt;</title>'
    baseline = '<title>Search:</title>'
    r = _V.verify('xss', payload, page, 200, baseline_response=baseline)
    assert r.is_vulnerable is False, r.evidence


def test_xss_payload_in_json_js_string_is_not_confirmed():
    """Reflected inside a JSON blob inlined in a JS block: `<` is JSON-encoded
    (\\u003c) or kept raw inside a *JS string*, in which case a tag doesn't
    fire — the browser sees it as a string literal, not DOM."""
    payload = "<svg onload=alert(1)>"
    page = ('<script>var cfg={"filters":{"search":"'
            '\\u003csvg onload=alert(1)\\u003e"}};</script>')
    baseline = '<script>var cfg={"filters":{"search":""}};</script>'
    r = _V.verify('xss', payload, page, 200, baseline_response=baseline)
    assert r.is_vulnerable is False, r.evidence


def test_xss_real_unescaped_tag_is_confirmed():
    """Genuine reflected XSS: payload reflected RAW in HTML body.
    Baseline-gated positive must still confirm."""
    payload = "<svg onload=alert(1)>"
    page = f'<p>Risultati per: {payload}</p>'
    baseline = '<p>Risultati per: </p>'
    r = _V.verify('xss', payload, page, 200, baseline_response=baseline)
    assert r.is_vulnerable is True, r.evidence


# ============================================================================ #
# #86 — CSRF: success-signal already present in baseline is NOT proof           #
# ============================================================================ #

from core.crawler.smart_vuln_crawler2 import SmartCrawler

_c = SmartCrawler._csrf_response_confirms


def test_csrf_success_signal_already_in_baseline_is_not_confirmed():
    """`updated` / `complete` / etc. appear in i18n strings on normal pages
    (WooCommerce 'Cart updated', 'Order complete') and are identical in
    baseline. Without a differential, they are not proof of forged action."""
    body = ('<html><body><a>cart updated</a><div>Order complete</div>'
            '<footer>Thank you</footer></body></html>')
    baseline = body  # Identical — no state change has happened.
    assert _c('POST', 200, body, baseline_response=baseline) is False


def test_csrf_empty_payload_is_not_confirmed():
    """An empty/whitespace payload cannot forge a state-changing action.
    Even if the response contains some success-signal word, with no payload
    we have no side-effect to attribute."""
    body = '<html>cart updated — Order complete</html>'
    baseline = '<html>no change yet</html>'
    # No payload at all: callers should never confirm CSRF with empty payload.
    # This belongs in the caller gate; _csrf_response_confirms itself receives
    # method/status/body, so we don't pass payload here. The caller gate must
    # short-circuit before invoking the helper.
    assert _c('POST', 200, body, baseline_response=baseline, payload='') is False
    assert _c('POST', 200, body, baseline_response=baseline, payload=' ') is False


def test_csrf_new_success_signal_not_in_baseline_is_confirmed():
    """Differential: the new success-signal appears ONLY after the POST.
    This is a real indicator of a forged action and must confirm."""
    body = '<html>Your password was changed successfully. Logged out.</html>'
    baseline = '<html><form>Change password</form></html>'
    assert _c('POST', 200, body, baseline_response=baseline, payload='pw=new') is True


def test_csrf_backwards_compat_no_baseline_still_works():
    """The helper's existing 3-arg signature must keep working (baseline opt)."""
    assert _c('POST', 200, 'Your password was changed successfully') is True
    assert _c('GET', 200, 'anything success') is False


# ============================================================================ #
# #82 — nodejs_express must NOT be detected on a stack whose header is PHP      #
# ============================================================================ #

from core.traceroute.application_traceroute_v4 import ProgressiveStackAnalyzer


class _NoRateLimiter:
    def wait(self):
        pass


class _BenignSession:
    """Always 404 behavioral paths — so only header/body signals count."""
    def get(self, *args, **kwargs):
        return _resp(404, 'not found', {})


def _framework_analyzer():
    a = ProgressiveStackAnalyzer('https://t.example')
    a.session = _BenignSession()
    a.rate_limiter = _NoRateLimiter()
    a.stack['layers'] = []
    return a


def test_nodejs_express_not_detected_on_php_stack_with_word_express_in_body():
    """Live FP (companyreports, edilnet): the header rule `headers:['x-powered-by']`
    produced +40 on every target because the match was against a haystack
    that literally began with `x-powered-by:` — the name of the header, not
    its value. Combined with the loose body pattern `express` (any English
    copy), nodejs_express reached 70/HIGH on PHP/Drupal/WP targets."""
    a = _framework_analyzer()
    response = _resp(
        200,
        '<html>Welcome to our business express delivery service!</html>',
        {'Server': 'nginx', 'X-Powered-By': 'PHP/8.1'},
    )
    a.deep_framework_fingerprinting(response)
    detected = {l['component'] for l in a.stack['layers'] if l['type'] == 'FRAMEWORK'}
    assert 'nodejs_express' not in detected, (
        f"nodejs_express falsely detected on PHP stack; layers={a.stack['layers']}"
    )


def test_nodejs_express_detected_when_header_value_is_actually_express():
    """Positive: a real Express server sends `X-Powered-By: Express`."""
    a = _framework_analyzer()
    response = _resp(
        200,
        '<html>api</html>',
        {'X-Powered-By': 'Express'},
    )
    a.deep_framework_fingerprinting(response)
    detected = {l['component'] for l in a.stack['layers'] if l['type'] == 'FRAMEWORK'}
    assert 'nodejs_express' in detected, (
        f"real Express header not detected; layers={a.stack['layers']}"
    )


# ============================================================================ #
# #76 — bare HTTP 500/503 must NOT confirm SQLi (no DB marker, no baseline)     #
# ============================================================================ #

def _sqli_crawler_stub():
    """Minimally-initialised SmartCrawler to exercise the legacy detection path.
    Compiles the regex patterns so sqli_patterns / rce_patterns are populated
    without any network/wordlist init."""
    c = SmartCrawler.__new__(SmartCrawler)
    c.verbose = False
    c.vuln_verifier = None
    c._is_payload_in_safe_context = lambda *a, **k: False
    c._compile_regex_patterns()
    return c


def test_sqli_bare_500_without_db_marker_is_not_confirmed():
    """Live FP (Juice Shop /rest/products/reviews?id='): a MongoDB endpoint
    returned 500 → tool confirmed SQLi CRITICAL on an app with no SQL. A bare
    500/503 without a DB engine marker is not proof of SQL injection."""
    c = _sqli_crawler_stub()
    # The method accesses response.status_code / response.text only.
    class R:
        def __init__(self, s, t): self.status_code, self.text, self.headers = s, t, {}
    resp = R(500, '<html>Internal Server Error</html>')
    payload = "' OR 1=1--"
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'sqli', None,
        baseline_response='<html>product list</html>') is False, (
        "bare 500 without DB marker must not self-confirm SQLi"
    )


def test_sqli_500_with_real_db_error_is_still_confirmed():
    c = _sqli_crawler_stub()
    class R:
        def __init__(self, s, t): self.status_code, self.text, self.headers = s, t, {}
    resp = R(500, (
        '<html><h1>Error</h1>'
        'You have an error in your SQL syntax; check the manual that corresponds '
        'to your MySQL server version for the right syntax to use near'
        '</html>'
    ))
    payload = "' OR 1=1--"
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'sqli', None,
        baseline_response='<html>product list</html>') is True


# ============================================================================ #

if __name__ == "__main__":
    import traceback

    passed = failed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                passed += 1
                print(f"  PASS {name}")
            except Exception:
                failed += 1
                print(f"  FAIL {name}")
                traceback.print_exc()
    print(f"\n{passed} passed, {failed} failed")
    raise SystemExit(1 if failed else 0)
