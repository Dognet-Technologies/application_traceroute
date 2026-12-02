"""Offline integration tests for SmartCrawler._xss_context_scan.

Proves the context-aware XSS path is wired correctly: it builds the inject
closure, drives probe_and_confirm_xss, records a finding with its context
sub-type on a vulnerable (unescaped) app, and records NOTHING on an app that
output-encodes correctly (no false positive) -- all without any network.

Uses SmartCrawler.__new__ to bypass the heavy __init__ (same pattern as
tests/test_crawler_fp.py).
"""

import html as _html
import urllib.parse

from core.crawler.smart_vuln_crawler2 import SmartCrawler, resolve_enabled_vuln_types


class _Resp:
    def __init__(self, text):
        self.text = text
        self.content = text.encode()
        self.status_code = 200

        class _Req:
            headers = {"User-Agent": "test"}
        self.request = _Req()


class _Session:
    """Fake session that reflects the tested parameter's value via `render`."""

    def __init__(self, render, param="q"):
        self.render = render
        self.param = param

    def _value(self, url, data):
        if data and self.param in data:
            return data[self.param]
        q = urllib.parse.urlparse(url).query
        vals = urllib.parse.parse_qs(q).get(self.param, [""])
        return vals[0]

    def get(self, url, **kw):
        return _Resp(self.render(self._value(url, None)))

    def post(self, url, data=None, **kw):
        return _Resp(self.render(self._value(url, data)))


class _Noop:
    def wait(self):
        pass

    def __getattr__(self, _):            # increment_requests / _payloads / _vulnerabilities
        return lambda *a, **k: None


class _Logger:
    def __init__(self):
        self.logged = []

    def log_vulnerability(self, **kw):
        self.logged.append(kw)


class _FakeLDB:
    def __init__(self):
        self.evidence = []

    def record_evidence_weight(self, **kw):
        self.evidence.append(kw)


def _crawler(render, learning_db=None, scan_id=None):
    c = SmartCrawler.__new__(SmartCrawler)
    c._url_circuit_broken = set()
    c.rate_limiter = _Noop()
    c.performance_monitor = _Noop()
    c.session = _Session(render)
    c.results = {"vulnerability_test_results": []}
    c.vuln_logger = _Logger()
    c.verbose = False
    c.learning_db = learning_db
    c.scan_id = scan_id
    return c


_EP = {"url": "http://t/x", "method": "GET", "parameters": [{"name": "q"}]}
_PARAM = {"name": "q"}


def test_scan_confirms_and_records_body_xss():
    c = _crawler(lambda v: f"<html><body>Hello {v}</body></html>")
    assert c._xss_context_scan(_EP, _PARAM) is True
    recs = c.results["vulnerability_test_results"]
    assert len(recs) == 1
    assert recs[0]["vulnerability_type"] == "xss"
    assert recs[0]["context"] == "html_body"
    assert recs[0]["confidence"] >= 85
    assert len(c.vuln_logger.logged) == 1


def test_scan_confirms_attribute_xss_context_recorded():
    c = _crawler(lambda v: f'<input value="{v}">')
    assert c._xss_context_scan(_EP, _PARAM) is True
    assert c.results["vulnerability_test_results"][0]["context"] == "attr_double"


def test_scan_no_record_on_escaped_app():
    # Correct output encoding -> no breakout -> no finding, no record (no FP).
    c = _crawler(lambda v: f"<body>{_html.escape(v)}</body>")
    assert c._xss_context_scan(_EP, _PARAM) is False
    assert c.results["vulnerability_test_results"] == []
    assert c.vuln_logger.logged == []


def test_scan_no_record_when_not_reflected():
    c = _crawler(lambda v: "<body>static</body>")
    assert c._xss_context_scan(_EP, _PARAM) is False
    assert c.results["vulnerability_test_results"] == []


def test_scan_records_evidence_to_learning_db_on_confirm():
    ldb = _FakeLDB()
    c = _crawler(lambda v: f"<body>Hello {v}</body>", learning_db=ldb, scan_id=42)
    assert c._xss_context_scan(_EP, _PARAM) is True
    assert len(ldb.evidence) == 1
    rec = ldb.evidence[0]
    assert rec["scan_id"] == 42
    assert rec["tool"] == "crawler"
    assert rec["context"] == "html_body"
    assert rec["evidence_type"] == "xss.html_body"
    assert rec["true_positive"] is True
    assert rec["lr"] > 1  # confidence 90 -> lr 9


def test_scan_no_learning_db_record_on_escaped_app():
    ldb = _FakeLDB()
    c = _crawler(lambda v: f"<body>{_html.escape(v)}</body>", learning_db=ldb, scan_id=42)
    assert c._xss_context_scan(_EP, _PARAM) is False
    assert ldb.evidence == []


def test_scan_skips_circuit_broken_url():
    c = _crawler(lambda v: f"<body>{v}</body>")
    c._url_circuit_broken = {"http://t/x"}
    assert c._xss_context_scan(_EP, _PARAM) is False


# --------------------------------------------------------------------------- #
# vulnerability-type selection (--xss/--ssti/... and -X/--exclude)
# --------------------------------------------------------------------------- #

ALL = SmartCrawler.TESTABLE_VULN_TYPES


def test_resolve_default_is_none():
    # No flags -> None means "test everything" (unchanged behaviour).
    assert resolve_enabled_vuln_types(set(), None, ALL) is None


def test_resolve_inclusion_only():
    assert resolve_enabled_vuln_types({"xss"}, None, ALL) == {"xss"}


def test_resolve_inclusion_multiple():
    assert resolve_enabled_vuln_types({"xss", "ssti"}, None, ALL) == {"xss", "ssti"}


def test_resolve_exclusion_only_is_all_minus():
    enabled = resolve_enabled_vuln_types(set(), ["xss"], ALL)
    assert "xss" not in enabled
    assert "ssti" in enabled and enabled == ALL - {"xss"}


def test_resolve_inclusion_minus_exclusion():
    enabled = resolve_enabled_vuln_types({"xss", "ssti"}, ["ssti"], ALL)
    assert enabled == {"xss"}


def test_resolve_cancel_out_raises():
    try:
        resolve_enabled_vuln_types({"xss"}, ["xss"], ALL)
    except ValueError:
        return
    raise AssertionError("expected ValueError when selection cancels out")


def test_vuln_type_enabled_honours_set():
    c = SmartCrawler.__new__(SmartCrawler)
    c.enabled_vuln_types = {"xss"}
    assert c._vuln_type_enabled("xss") is True
    assert c._vuln_type_enabled("XSS") is True          # case-insensitive
    assert c._vuln_type_enabled("sqli") is False


def test_vuln_type_enabled_none_means_all():
    c = SmartCrawler.__new__(SmartCrawler)
    c.enabled_vuln_types = None
    assert c._vuln_type_enabled("sqli") is True


def test_vuln_type_enabled_safe_when_unset():
    # Objects built via __new__ without the attribute default to "all".
    c = SmartCrawler.__new__(SmartCrawler)
    assert c._vuln_type_enabled("rce") is True


# --------------------------------------------------------------------------- #
# throughput controls: --rps / --workers edge cases (no crash)
# --------------------------------------------------------------------------- #

def test_ratelimiter_zero_rps_is_unlimited_no_crash():
    from core.crawler.smart_vuln_crawler2 import RateLimiter
    rl = RateLimiter(requests_per_second=0)       # was ZeroDivisionError
    assert rl.min_interval == 0.0
    rl.wait()                                      # must not sleep / crash
    rl.set_rate(0)
    assert rl.min_interval == 0.0


def test_ratelimiter_negative_rps_is_unlimited():
    from core.crawler.smart_vuln_crawler2 import RateLimiter
    assert RateLimiter(requests_per_second=-5).min_interval == 0.0


def test_ratelimiter_positive_rps_sets_interval():
    from core.crawler.smart_vuln_crawler2 import RateLimiter
    assert RateLimiter(requests_per_second=20).min_interval == 1.0 / 20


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
