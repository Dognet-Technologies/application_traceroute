"""
Regression tests for crawler false-positive reduction seen on real targets.

#2 SSTI (and sibling injection classes) were reported as CONFIRMED CRITICAL
even when the payload returned a WAF/deny status (e.g. 403). A blocked request
proves the payload was NOT executed, so for classes that require positive
in-response evidence the finding is UNCONFIRMED, not a confirmed critical.

Plain-assert based: runs under pytest (CI) and standalone via
``python -m tests.test_crawler_fp``.
"""

from core.crawler.smart_vuln_crawler2 import VulnerabilityLogger as VL
from core.crawler.smart_vuln_crawler2 import SmartCrawler
from core.crawler.smart_vuln_crawler2 import BehavioralContextEngine
from core.crawler.smart_vuln_crawler2 import ParameterAnalyzer, WordlistMapper


def test_injection_on_waf_block_is_unconfirmed():
    assert VL.is_blocked_unconfirmed(403, 'SSTI') is True
    assert VL.is_blocked_unconfirmed(403, 'ssti') is True, "type match is case-insensitive"
    assert VL.is_blocked_unconfirmed(429, 'XSS') is True
    assert VL.is_blocked_unconfirmed(406, 'SQLI') is True
    assert VL.is_blocked_unconfirmed(503, 'RCE') is True
    assert VL.is_blocked_unconfirmed(502, 'LFI') is True


def test_evidence_classes_on_executed_status_are_not_suppressed():
    # 200: payload went through -> normal detection path keeps its verdict
    assert VL.is_blocked_unconfirmed(200, 'SSTI') is False
    # 500: error-based injections legitimately surface via server errors
    assert VL.is_blocked_unconfirmed(500, 'SQLI') is False
    # 400 is ambiguous (app rejection vs WAF) -> do not suppress
    assert VL.is_blocked_unconfirmed(400, 'XSS') is False


def test_non_evidence_classes_are_not_gated_here():
    # CSRF / open-redirect / clickjacking don't require in-response payload
    # evidence; their FP handling is separate, so the block gate ignores them.
    assert VL.is_blocked_unconfirmed(403, 'CSRF') is False
    assert VL.is_blocked_unconfirmed(403, 'CLICKJACKING') is False


def test_missing_status_is_not_suppressed():
    assert VL.is_blocked_unconfirmed(None, 'SSTI') is False
    assert VL.is_blocked_unconfirmed(0, 'SSTI') is False


# ---- #3 CSRF: no longer flagged on safe methods or by mere page size ----

_c = SmartCrawler._csrf_response_confirms


def test_csrf_not_confirmed_on_safe_methods():
    # GET/HEAD are safe methods: re-rendering a page is not a forged action.
    assert _c('GET', 200, 'Welcome back! dashboard updated') is False
    assert _c('HEAD', 200, 'anything success') is False


def test_csrf_not_confirmed_by_page_size_alone():
    # The old catch-all `len(text) > 100` made every normal page a CSRF.
    big_normal_page = 'x' * 5000  # large but no success/action signal
    assert _c('POST', 200, big_normal_page) is False


def test_csrf_confirmed_on_state_change_with_success_signal():
    assert _c('POST', 200, 'Your password was changed successfully') is True
    assert _c('DELETE', 200, 'Account deleted') is True
    assert _c('PUT', 200, 'profile updated') is True


def test_csrf_not_confirmed_when_token_error_present():
    assert _c('POST', 200, 'CSRF token invalid, request rejected') is False


def test_csrf_not_confirmed_on_non_200():
    assert _c('POST', 403, 'forbidden') is False
    assert _c('POST', 302, 'redirecting... success') is False


# ---- #5 speed: payload batching for parallel testing ----

def test_chunk_splits_into_batches():
    chunks = list(SmartCrawler._chunk(list(range(10)), 4))
    assert chunks == [[0, 1, 2, 3], [4, 5, 6, 7], [8, 9]]


def test_chunk_covers_every_item_once():
    seq = list(range(37))
    flat = [x for c in SmartCrawler._chunk(seq, 5) for x in c]
    assert flat == seq, "batching must not drop or duplicate payloads"


def test_chunk_clamps_non_positive_size():
    # A bad worker count must not wedge into zero-length (infinite) chunks.
    assert list(SmartCrawler._chunk([1, 2, 3], 0)) == [[1], [2], [3]]
    assert list(SmartCrawler._chunk([], 4)) == []


# ---- #4 SQLi FP: UNION detection needs NEW db output, not reflection ----

_u = SmartCrawler._sqli_union_output_confirms
_UNION = "' UNION SELECT NULL--"


def test_sqli_reflection_alone_is_not_confirmation():
    # The payload echoed back into the page (form re-render / error echo) is
    # NOT SQL injection — this was the live FP on every login/register form.
    reflected = f"<input value=\"{_UNION}\"> Login failed"
    assert _u(_UNION, reflected, baseline_text="<input value=''> Login") is False


def test_sqli_preexisting_version_is_not_confirmation():
    # A version-looking string already on the page must not confirm SQLi.
    page = "Powered by jQuery 3.6.0 and Bootstrap 5.2.1"
    assert _u(_UNION, page, baseline_text=page) is False


def test_sqli_new_db_output_confirms():
    base = "Login page"
    leaked = "Login page information_schema.tables root@localhost"
    assert _u(_UNION, leaked, baseline_text=base) is True


def test_sqli_db_output_present_in_baseline_is_not_new():
    both = "debug: information_schema loaded"
    assert _u(_UNION, both, baseline_text=both) is False


def test_sqli_requires_union_or_select_payload():
    leaked = "information_schema.tables"
    assert _u("' OR 1=1--", leaked, baseline_text="x") is False


# ---- crash fix: analyze_url_parameters_immediately referenced an undefined
#      ``params`` → NameError on EVERY URL carrying a query string ------------

class _FakeBehavioral:
    def fingerprint_endpoint(self, *a, **k):
        return {}

    def predict_vulnerabilities(self, _results):
        return []


class _FakeParamAnalyzer:
    def __init__(self):
        self.seen_param_names = None

    def analyze_parameter(self, name, value, response_text):
        return []

    def analyze_parameter_context(self, param_name, all_param_names):
        # Capture what the (previously crashing) line now computes.
        self.seen_param_names = list(all_param_names)
        return {'confidence_boost': 0, 'context': '', 'reason': ''}


class _FakeWordlistMapper:
    def get_wordlists_for_vulnerability(self, _vt, _tech=None):
        return []


def _make_bare_crawler():
    c = SmartCrawler.__new__(SmartCrawler)  # bypass heavy __init__ / network
    c.verbose = False
    c.session = None
    c.rate_limiter = None
    c.endpoints = []
    c.results = {'behavioral_analysis_results': [], 'technologies': {}}
    c.behavioral_engine = _FakeBehavioral()
    c.param_analyzer = _FakeParamAnalyzer()
    c.merge_vulnerability_predictions = lambda *a, **k: []  # no vulns → no deep path
    # Since _augment_with_endpoint_oneshots was added, the "no deep path"
    # contract depends on these two attributes being present as stubs:
    # CORS (universal predictor) now appends to the empty list, so the
    # verbose/wordlist/dispatch branches are reached.
    c.wordlist_mapper = _FakeWordlistMapper()
    c.test_vulnerability_immediately = lambda *a, **k: None
    return c


def test_query_param_analysis_does_not_crash_and_sees_all_names():
    c = _make_bare_crawler()
    # Two query params: the old code raised NameError here instead of analysing.
    c.analyze_url_parameters_immediately(
        "http://t.example/x.jsp?a=1&b=2", "<html>irrelevant</html>"
    )
    assert c.param_analyzer.seen_param_names == ['a', 'b']
    # Both params recorded on the endpoint.
    assert len(c.endpoints) == 1
    assert [p['name'] for p in c.endpoints[0]['parameters']] == ['a', 'b']


# ---- M3: form record is built by a testable helper -------------------------

def test_build_form_record_shape():
    rec = SmartCrawler._build_form_record(
        source_url="http://t.example/login.jsp",
        action="http://t.example/doLogin",
        method="POST",
        parameters=[{'name': 'uid'}, {'name': 'passw'}, {'name': 'btnSubmit'}],
    )
    assert rec == {
        'url': "http://t.example/doLogin",
        'method': "POST",
        'action': "http://t.example/doLogin",
        'inputs': ['uid', 'passw', 'btnSubmit'],
        'source_page': "http://t.example/login.jsp",
    }


def test_build_form_record_skips_nameless_inputs():
    rec = SmartCrawler._build_form_record(
        source_url="http://t.example/x",
        action="http://t.example/x",
        method="GET",
        parameters=[{'name': 'q'}, {'name': ''}, {'other': 'k'}],
    )
    assert rec['inputs'] == ['q'], "only named inputs are recorded"


# ---- legacy inline detection: reflection/weak-evidence must not confirm -----
# analyze_response_for_vulnerability() has a SECOND detection stack (independent
# of VulnerabilityVerifier) that produced the XXE/XPATH false positives seen
# live on demo.testfire.net even after the verifier was fixed.

class _FakeResponse:
    def __init__(self, status_code=200, text="", headers=None):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}


def _make_detection_crawler():
    c = SmartCrawler.__new__(SmartCrawler)
    c.verbose = False
    c.vuln_verifier = None  # exercise the LEGACY path directly
    c._is_payload_in_safe_context = lambda *a, **k: False
    return c


def test_legacy_xxe_reflected_doctype_is_not_confirmed():
    c = _make_detection_crawler()
    payload = '<!DOCTYPE autofillupload [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
    page = f"<html>Invalid input: {payload} rejected</html>"
    base = "<html>Invalid input:  rejected</html>"
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'xxe', None, baseline_response=base) is False


def test_legacy_xxe_real_passwd_is_confirmed():
    c = _make_detection_crawler()
    payload = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
    page = "<html>root:x:0:0:root:/root:/bin/bash</html>"
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'xxe', None, baseline_response="<html>ok</html>") is True


def test_legacy_waf_403_block_is_not_confirmed():
    # FP live (IKEA): ' OR 1=1-- → 403 pagina-blocco WAF, molto diversa dal
    # baseline 200 → la euristica legacy "diversa dal baseline" la segnalava
    # SQLI CRITICAL. Un blocco 403/406/429 non è MAI conferma (e così scatta il
    # ramo on-demand evasion invece di produrre un finding fasullo).
    c = _make_detection_crawler()
    baseline = "<html>" + "normal search results " * 500 + "</html>"
    block_page = "<html>Access Denied - Request blocked (ref 10.0.0.1)</html>"
    for code in (403, 406, 429):
        resp = _FakeResponse(code, block_page)
        assert c.analyze_response_for_vulnerability(
            resp, "' OR 1=1--", 'sqli', None, baseline_response=baseline) is False


def test_legacy_xpath_longer_response_is_not_confirmed():
    c = _make_detection_crawler()
    # payload with '//' (matched the old Check 3) and a response that is simply
    # bigger than baseline (matched the old Check 4 size>50) — pure FP.
    payload = "* [x](https://example.com/a//b)"
    page = "<html>" + "<li>result</li>" * 50 + "</html>"
    base = "<html>no results</html>"
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'xpath', None, baseline_response=base) is False


def test_legacy_xpath_error_is_confirmed():
    c = _make_detection_crawler()
    page = "<html>javax.xml.xpath.XPathException: invalid xpath</html>"
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, "' or '1'='1", 'xpath', None, baseline_response="<html>ok</html>") is True


def test_legacy_xss_escaped_event_handler_is_not_confirmed():
    # firing range /escape/serverside/escapeHtml/tagname: the tag is HTML-escaped
    # (&lt;img ...&gt;) but "onerror=" survives escaping as bare text. The legacy
    # on\w+= heuristic used to flag this -> false positive. Now it must not.
    c = _make_detection_crawler()
    payload = "<img src=x onerror=alert(1)>"
    page = "<&lt;img src=x onerror=alert(1)&gt;>"
    base = "<&lt;a&gt;>"
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'xss', None, baseline_response=base) is False


def test_legacy_xss_live_event_handler_is_confirmed():
    # Same payload reflected RAW into a live tag -> genuine XSS, still confirmed.
    c = _make_detection_crawler()
    payload = "<img src=x onerror=alert(1)>"
    page = "<div><img src=x onerror=alert(1)></div>"
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'xss', None, baseline_response="<div></div>") is True


def test_legacy_xss_escaped_javascript_scheme_is_not_confirmed():
    # javascript: surviving as escaped text (not inside a live tag) is inert.
    c = _make_detection_crawler()
    payload = '<a href="javascript:alert(1)">x</a>'
    page = "Your link: &lt;a href=&quot;javascript:alert(1)&quot;&gt;x&lt;/a&gt;"
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'xss', None, baseline_response="Your link: ") is False


def test_legacy_nosqli_size_change_is_not_confirmed():
    c = _make_detection_crawler()
    page = "<html>" + "x" * 2000 + "</html>"
    base = "<html>login</html>"
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, "[$ne]=1", 'nosqli', None, baseline_response=base) is False


def test_legacy_ldapi_size_change_is_not_confirmed():
    c = _make_detection_crawler()
    page = "<html>" + "x" * 2000 + "</html>"
    base = "<html>login</html>"
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, "*)(uid=*", 'ldapi', None, baseline_response=base) is False


# --- legacy SSTI: a reflected engine NAME is not an engine disclosure ---------
# Live demo.testfire.net FP: these payloads carry the engine name inside them
# (freemarker/velocity/smarty), so reflecting the payload made the legacy
# "engine disclosure" and "template error" checks self-confirm.

def test_legacy_ssti_reflected_freemarker_name_is_not_confirmed():
    c = _make_detection_crawler()
    payload = '${"freemarker.template.utility.Execute"?new()("id")}'
    page = f"<html>Thank you. We received: {payload} (invalid)</html>"
    base = "<html>Thank you. We received:  (invalid)</html>"
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'ssti', None, baseline_response=base) is False


def test_legacy_ssti_reflected_velocity_name_is_not_confirmed():
    c = _make_detection_crawler()
    payload = '$field.in("org.apache.velocity.runtime.RuntimeConstants")'
    page = f"<html>content={payload}</html>"
    base = "<html>content=</html>"
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'ssti', None, baseline_response=base) is False


def test_legacy_ssti_reflected_smarty_name_is_not_confirmed():
    c = _make_detection_crawler()
    payload = '$smarty.config'
    page = f"<html>content={payload}</html>"
    base = "<html>content=</html>"
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'ssti', None, baseline_response=base) is False


def test_legacy_ssti_real_math_evaluation_is_confirmed():
    # True positive preserved: the engine actually computed 49163*49163.
    c = _make_detection_crawler()
    payload = "{{49163*49163}}"
    page = "<html>result: 2417000569</html>"  # product, payload NOT reflected
    base = "<html>result: </html>"
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'ssti', None, baseline_response=base) is True


# ---- LFI: confirm only on real file content/errors, baseline-gated ----------
# Live FP (www.ikea.com): the path-traversal payload returned the normal
# homepage, which naturally contains "Warning ... include" text, and the old
# loose LFI indicator list confirmed a phantom HIGH (CVSS 8.0) LFI. The fix
# strips the reflected payload and gates every marker NEW-vs-baseline.

def test_legacy_lfi_warning_include_text_in_page_is_not_confirmed():
    c = _make_detection_crawler()
    payload = "..%c0%af..%c0%af..%c0%afetc/passwd"
    # Homepage text that merely mentions "Warning" and "include" (the ikea case)
    page = "<html>Warning: this page may include third-party content</html>"
    base = "<html>Warning: this page may include third-party content</html>"
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'lfi', None, baseline_response=base) is False


def test_legacy_lfi_reflected_payload_is_not_confirmed():
    c = _make_detection_crawler()
    # The echoed path must not confirm itself even if it looks file-ish.
    payload = "../../../etc/passwd"
    page = f"<html>File not found: {payload}</html>"
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'lfi', None, baseline_response="<html>ok</html>") is False


def test_legacy_lfi_php_markup_in_normal_page_is_not_confirmed():
    c = _make_detection_crawler()
    # A page/JS bundle that contains "<%" or "<?php"-like tokens is NOT LFI.
    payload = "../../../etc/passwd"
    page = "<html><script>var t='<% templ %>'; // include() stub</script></html>"
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'lfi', None, baseline_response="<html>ok</html>") is False


def test_legacy_lfi_real_passwd_content_is_confirmed():
    c = _make_detection_crawler()
    payload = "../../../etc/passwd"
    page = "<html>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin</html>"
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'lfi', None, baseline_response="<html>ok</html>") is True


def test_legacy_lfi_php_warning_caused_by_injection_is_confirmed():
    c = _make_detection_crawler()
    # Real PHP file-op error on the injected path, absent from baseline.
    payload = "../../../etc/passwd"
    page = ("<html>Warning: include(../../../etc/passwd): failed to open "
            "stream: No such file or directory in /var/www/index.php</html>")
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'lfi', None, baseline_response="<html>home</html>") is True


# ---- SSTI/XXE: a bare HTTP 500 is NOT confirmation --------------------------
# Live FP (OWASP Juice Shop): the SSTI probe {{7*'7'}} contains a quote that
# broke the SQL query -> HTTP 500 SQLITE_ERROR (no template processing at all),
# but a generic "500 -> vulnerable" shortcut reported SSTI CRITICAL. Only the
# evidence-based branches (computed result / engine error / file content) may
# confirm; a backend error on injected syntax is not template/XML evaluation.

def test_legacy_ssti_sql_error_500_is_not_confirmed():
    c = _make_detection_crawler()
    payload = "{{7*'7'}}"
    page = ("<html><head><title>Error: SQLITE_ERROR: near \"7\": syntax error"
            "</title></head><body>error</body></html>")
    resp = _FakeResponse(500, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'ssti', None, baseline_response="<html>ok</html>") is False


def test_legacy_xxe_generic_error_500_is_not_confirmed():
    c = _make_detection_crawler()
    payload = '<!DOCTYPE foo [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
    page = "<html>Internal Server Error</html>"   # no file content, no parser error
    resp = _FakeResponse(500, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'xxe', None, baseline_response="<html>ok</html>") is False


def test_legacy_ssti_real_template_error_on_500_still_confirmed():
    # True positive preserved: a genuine engine error (absent from baseline,
    # not reflected from the payload) still confirms, even on a 500.
    c = _make_detection_crawler()
    payload = "{{bad}}"
    page = "<html>jinja2.exceptions.UndefinedError: 'bad' is undefined</html>"
    resp = _FakeResponse(500, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'ssti', None, baseline_response="<html>ok</html>") is True


# ---- open-redirect legacy JS check: precedence FP ---------------------------
# Regression: `A if C else B in X` bound as `(A) if C else (B in X)`, so any
# payload containing "//" made the condition the truthy domain string, flagging
# every page with an external window.location redirect as open-redirect.

def test_legacy_open_redirect_js_external_redirect_is_not_confirmed():
    c = _make_detection_crawler()
    payload = "https://evil.com/"
    # Benign page that redirects to an UNRELATED external domain (analytics).
    page = '<script>window.location = "https://analytics.vendor.com/t"</script>'
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'open_redirect', None, baseline_response="<html>home</html>") is False


def test_legacy_open_redirect_js_to_payload_domain_is_confirmed():
    c = _make_detection_crawler()
    payload = "https://evil.com/"
    page = '<script>window.location = "https://evil.com/pwned"</script>'
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'open_redirect', None, baseline_response="<html>home</html>") is True


# ---- legacy RCE: a 404 "Not Found" must not confirm RCE --------------------

def test_legacy_rce_404_not_found_is_not_confirmed():
    # Must be a body that ACTUALLY triggered the old `not found$` pattern: a
    # plaintext 404 ending in "not found" (common for REST/plaintext APIs). The
    # old legacy RCE branch confirmed on this; the fix (pattern removed) does not.
    # (An HTML "...Not Found</title>" never matched `$` and would pass trivially,
    # giving a false sense of coverage — verified against the pre-fix code.)
    c = _make_detection_crawler()
    payload = ";id"
    page = "404: requested resource not found"
    resp = _FakeResponse(404, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'rce', None, baseline_response="<html>home ok content</html>") is False


def test_legacy_rce_shell_error_is_confirmed():
    c = _make_detection_crawler()
    payload = ";id"
    page = "<pre>sh: 1: id: command not found</pre>"
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'rce', None, baseline_response="<html>home</html>") is True


# ---- legacy XPath auth-bypass: auth-specific markers only -------------------

def test_legacy_xpath_authbypass_loose_words_not_confirmed():
    c = _make_detection_crawler()
    payload = "' or '1'='1"
    page = "<html>Welcome! your dashboard — profile — logout</html>"
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'xpath', None, baseline_response="<html>login</html>") is False


def test_legacy_xpath_authbypass_real_marker_confirmed():
    c = _make_detection_crawler()
    payload = "' or '1'='1"
    page = '{"authentication":{"token":"eyJ0eXAiOiJKV1QiLCJhbGci"}}'
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'xpath', None, baseline_response='{"status":"error"}') is True


# ---- SSRF legacy: reflected payload URL must not self-confirm ---------------

def test_legacy_ssrf_reflected_payload_url_not_confirmed():
    c = _make_detection_crawler()
    payload = "http://metadata.google.internal/computeMetadata/v1/"
    page = f"<p>could not fetch {payload} (blocked)</p>"   # URL only echoed
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'ssrf', None, baseline_response="<html>home</html>") is False


def test_legacy_ssrf_real_metadata_confirmed():
    c = _make_detection_crawler()
    payload = "http://169.254.169.254/latest/meta-data/"
    page = "ami-id: ami-0abc\ninstance-id: i-123\nsecurity-groups: default"
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'ssrf', None, baseline_response="<html>home</html>") is True


# ---- LDAP injection: auth-bypass needs auth-specific markers, not words -----
# Regression: the old ldapi Check 3 confirmed on loose English (welcome/logged
# in/dashboard/logout) — the same FP source removed from SQLi auth-bypass.

def test_legacy_ldapi_loose_words_not_confirmed():
    c = _make_detection_crawler()
    payload = "*)(uid=*))(|(uid=*"   # contains the '*)(' bypass pattern
    page = "<html>Welcome! dashboard — click logout</html>"
    base = "<html>login</html>"
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'ldapi', None, baseline_response=base) is False


def test_legacy_ldapi_real_auth_marker_confirmed():
    c = _make_detection_crawler()
    payload = "*)(uid=*))(|(uid=*"
    page = '{"authentication":{"token":"eyJ0eXAiOiJKV1QiLCJhbGci"}}'
    base = '{"status":"error"}'
    resp = _FakeResponse(200, page)
    assert c.analyze_response_for_vulnerability(
        resp, payload, 'ldapi', None, baseline_response=base) is True


# --- free-text form inputs must be routed to XSS (reflected-XSS sink) --------
# Live demo.testfire.net miss: the <input type="text" name="query"> search box
# (the textbook reflected XSS) was never XSS-tested. A form field has no value
# at analysis time so the reflection check can't fire, and 'query' matches the
# SQLi/XPath name patterns, which suppressed the unknown-param XSS fallback.

def test_text_input_types_are_xss_reflectable():
    for t in ('text', 'search', 'url', 'email', 'tel', 'textarea', '', None):
        assert SmartCrawler._is_text_reflectable_input(t) is True, t


def test_non_text_input_types_are_not_xss_reflectable():
    for t in ('submit', 'button', 'file', 'checkbox', 'radio', 'image', 'reset'):
        assert SmartCrawler._is_text_reflectable_input(t) is False, t


def test_search_query_param_name_alone_does_not_predict_xss():
    # Documents the gap the form-level routing closes: with no reflected value,
    # name-pattern analysis of 'query' yields SQLi/NoSQLi/XPath but NOT XSS.
    from core.crawler.smart_vuln_crawler2 import ParameterAnalyzer
    vulns = ParameterAnalyzer().analyze_parameter('query', '', '<html>nothing</html>')
    types = {v['type'] for v in vulns}
    assert 'xss' not in types
    # ...so the form path must add it, because a text input IS reflectable:
    assert SmartCrawler._is_text_reflectable_input('text') is True


# ---- behavioral mapping: file-operation must predict a TESTABLE vector ------
# testfire's index.jsp?content= is a file-include param. The behavioral engine
# detected a file operation but mapped it to RFI ONLY — and RFI has no payloads
# ("No payloads available for rfi"), so the real file inclusion was never
# tested while LFI (which HAS payloads: ../../etc/passwd) was not predicted.

def _bare_behavioral():
    e = BehavioralContextEngine.__new__(BehavioralContextEngine)
    e.technology_hints = {}
    return e


def test_remote_file_inclusion_also_predicts_lfi():
    e = _bare_behavioral()
    preds = e.predict_vulnerabilities(
        {'file_operations': {'detected': True, 'confidence': 80,
                             'type': 'remote_file_inclusion_possible'}})
    types = {p['type'] for p in preds}
    assert 'lfi' in types, "LFI (the testable local vector) must be predicted"
    assert 'rfi' in types, "RFI still flagged when remote inclusion looks possible"


def test_local_file_operation_predicts_lfi_only():
    e = _bare_behavioral()
    preds = e.predict_vulnerabilities(
        {'file_operations': {'detected': True, 'confidence': 70,
                             'type': 'local_file_read'}})
    types = {p['type'] for p in preds}
    assert 'lfi' in types
    assert 'rfi' not in types


# ---- #2 name-pattern precision: XXE must not be predicted on generic text ---

_pa = ParameterAnalyzer()


def _pred_types(name, value="x", text="<html><p>hi</p></html>", ct=""):
    return {v['type'] for v in _pa.analyze_parameter(name, value, text, content_type=ct)}


def test_xxe_name_pattern_not_overbroad():
    # Generic text params (testfire's ?content=) must NOT be predicted XXE by
    # name alone — XXE on a non-XML param was pure wasted testing / FP source.
    for n in ('content', 'data', 'input', 'request', 'body'):
        assert 'xxe' not in _pred_types(n), n


def test_xxe_still_predicted_on_xml_names_and_content_type():
    assert 'xxe' in _pred_types('xmldata')
    assert 'xxe' in _pred_types('soap')
    # content-type route still works for a neutral name
    assert 'xxe' in _pred_types('field', ct='application/xml')


def test_content_param_predicts_lfi_by_name():
    # ?content= is a file-include vector; predict LFI even without behavioral.
    assert 'lfi' in _pred_types('content')


# ---- #3 wordlist keyword precision: no cross-contamination -------------------

def test_wordlist_keywords_not_cross_contaminated():
    m = WordlistMapper()
    assert 'injection' not in m.vuln_keywords['sqli']
    assert 'injection' not in m.vuln_keywords['ssti']
    assert 'html' not in m.vuln_keywords['xss']
    assert 'script' not in m.vuln_keywords['xss']
    # specific keywords retained
    assert {'ssti', 'template', 'jinja'} <= set(m.vuln_keywords['ssti'])
    assert {'sql', 'sqli'} <= set(m.vuln_keywords['sqli'])
    assert {'xss', 'cross-site'} <= set(m.vuln_keywords['xss'])


# ---- #4 out-of-band (interactsh) confirmation for blind RFI/SSRF ------------

class _FakeInteraction:
    def __init__(self, full_id, protocol='dns', remote_address='8.8.8.8'):
        self.full_id = full_id
        self.protocol = protocol
        self.remote_address = remote_address
        self.timestamp = ''


class _FakeOOBProvider:
    def __init__(self, domain='c0ffee.oast.pro', interactions=None, available=True):
        self.available = available
        self._domain = domain
        self._interactions = interactions or []
        self.closed = False

    def register(self):
        return self._domain if self.available else None

    def poll(self, wait=0.0):
        return list(self._interactions)

    def close(self):
        self.closed = True


class _RecordingLogger:
    def __init__(self):
        self.logged = []

    def log_vulnerability(self, **kw):
        self.logged.append(kw)


def _oob_crawler(provider):
    import threading as _t
    c = SmartCrawler.__new__(SmartCrawler)
    c.oob_provider = provider
    c._oob_domain = None
    c._oob_canaries = {}
    c._oob_registered = _t.Event()
    c._oob_register_started = False
    c._oob_unavailable_warned = False
    c.rate_limiter = None
    c.vuln_logger = _RecordingLogger()
    c._sent = []
    c._send_raw_payload = lambda ep, p, val: c._sent.append(val)
    return c


def test_oob_correlate_matches_token_and_dedups_per_protocol():
    canaries = {'abc123': {'endpoint': 'http://t/x', 'param': 'url', 'vuln_type': 'ssrf'}}
    inters = [
        _FakeInteraction('abc123.c0ffee.oast.pro', 'dns'),
        _FakeInteraction('abc123.c0ffee.oast.pro', 'dns'),   # duplicate → collapsed
        _FakeInteraction('abc123.c0ffee.oast.pro', 'http'),  # different protocol → kept
        _FakeInteraction('nomatch.c0ffee.oast.pro', 'dns'),  # unknown token → ignored
    ]
    out = SmartCrawler._oob_correlate(inters, canaries)
    protocols = sorted(proto for (_c, i) in out for proto in [i.protocol])
    assert protocols == ['dns', 'http'], protocols
    assert all(ctx['vuln_type'] == 'ssrf' for ctx, _i in out)


def test_send_oob_probes_registers_canary_and_injects_domain():
    prov = _FakeOOBProvider(domain='c0ffee.oast.pro')
    c = _oob_crawler(prov)
    c._send_oob_probes({'url': 'http://t/p'}, {'name': 'content'}, 'rfi')
    assert len(c._oob_canaries) == 1
    token = next(iter(c._oob_canaries))
    assert c._oob_canaries[token]['vuln_type'] == 'rfi'
    # every injected value carries the unique canary subdomain
    assert c._sent and all(f"{token}.c0ffee.oast.pro" in v for v in c._sent)


def test_finalize_oob_logs_confirmed_finding():
    prov = _FakeOOBProvider(domain='c0ffee.oast.pro')
    c = _oob_crawler(prov)
    c._send_oob_probes({'url': 'http://t/p'}, {'name': 'url'}, 'ssrf')
    token = next(iter(c._oob_canaries))
    prov._interactions = [_FakeInteraction(f'{token}.c0ffee.oast.pro', 'http')]
    c._finalize_oob()
    assert len(c.vuln_logger.logged) == 1
    rec = c.vuln_logger.logged[0]
    assert rec['vulnerability_type'] == 'ssrf'
    assert rec['parameter'] == 'url'
    assert rec['confidence'] == 95
    assert prov.closed is True


def test_finalize_oob_no_callback_logs_nothing():
    prov = _FakeOOBProvider(domain='c0ffee.oast.pro')
    c = _oob_crawler(prov)
    c._send_oob_probes({'url': 'http://t/p'}, {'name': 'url'}, 'ssrf')
    prov._interactions = []  # server never fetched the canary
    c._finalize_oob()
    assert c.vuln_logger.logged == []


def test_oob_is_noop_when_provider_unavailable():
    c = _oob_crawler(_FakeOOBProvider(available=False))
    c._oob_registered = __import__('threading').Event()
    c._oob_register_started = False
    c._oob_unavailable_warned = False
    c._send_oob_probes({'url': 'http://t/p'}, {'name': 'url'}, 'ssrf')
    assert c._oob_canaries == {}
    assert c._sent == []
    assert c._oob_unavailable_warned is True  # M2: warned once
    c._finalize_oob()  # must not raise
    assert c.vuln_logger.logged == []


def test_oob_background_registration_sets_domain():
    import threading as _t
    prov = _FakeOOBProvider(domain='beef.oast.pro')
    c = _oob_crawler(prov)
    c._oob_registered = _t.Event()
    c._oob_register_started = False
    c._start_oob_registration()
    assert c._oob_register_started is True
    # background thread resolves quickly with the fake provider
    assert c._oob_registered.wait(timeout=2.0) is True
    assert c._oob_domain == 'beef.oast.pro'
    assert c._ensure_oob() == 'beef.oast.pro'  # non-blocking, returns ready domain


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
