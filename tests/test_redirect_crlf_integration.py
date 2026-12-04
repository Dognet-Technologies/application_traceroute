"""Offline integration tests for SmartCrawler._open_redirect_context_scan and
._crlf_context_scan (response-aware engines via _make_send).

Proves both are wired: build the send closure, drive the confirm, record a
finding (+ learning_db evidence) on a vulnerable app, and record NOTHING on a
safe app. Offline (SmartCrawler.__new__).
"""

import urllib.parse

from core.crawler.smart_vuln_crawler2 import SmartCrawler
from core.detection.open_redirect_context import CANARY
from core.detection.crlf_context import MARKER


class _Resp:
    def __init__(self, status=200, headers=None, text=""):
        self.status_code = status
        self.headers = headers or {}
        self.text = text
        self.content = text.encode()

        class _Req:
            headers = {"User-Agent": "t"}
        self.request = _Req()


class _Session:
    def __init__(self, app, param="next"):
        self.app = app
        self.param = param

    def _val(self, url, data):
        if data and self.param in data:
            return data[self.param]
        q = urllib.parse.urlparse(url).query
        return urllib.parse.parse_qs(q).get(self.param, [""])[-1]

    def get(self, url, **k):
        return self.app(self._val(url, None))

    def post(self, url, data=None, json=None, **k):
        return self.app(self._val(url, json if json is not None else data))


class _Noop:
    def wait(self):
        pass

    def __getattr__(self, _):
        return lambda *a, **k: None


class _Logger:
    def __init__(self):
        self.logged = []

    def log_vulnerability(self, **kw):
        self.logged.append(kw)


class _LDB:
    def __init__(self):
        self.evidence = []

    def record_evidence_weight(self, **kw):
        self.evidence.append(kw)


def _crawler(app, param="next", learning_db=None, scan_id=None):
    c = SmartCrawler.__new__(SmartCrawler)
    c._url_circuit_broken = set()
    c.rate_limiter = _Noop()
    c.performance_monitor = _Noop()
    c.session = _Session(app, param=param)
    c.results = {"vulnerability_test_results": []}
    c.vuln_logger = _Logger()
    c.verbose = False
    c.learning_db = learning_db
    c.scan_id = scan_id
    return c


_EP = {"url": "http://t/go", "method": "GET",
       "parameters": [{"name": "next", "value": "/home"}]}
_PARAM = {"name": "next", "value": "/home"}


# ---- open redirect ----------------------------------------------------------

def test_open_redirect_confirmed_and_recorded():
    ldb = _LDB()

    def app(v):
        # Reflects the user-controlled value into Location (vulnerable).
        if CANARY in v:
            return _Resp(302, {"Location": v})
        return _Resp(200, {}, "home")
    c = _crawler(app, learning_db=ldb, scan_id=3)
    assert c._open_redirect_context_scan(_EP, _PARAM) is True
    rec = c.results["vulnerability_test_results"][0]
    assert rec["vulnerability_type"] == "open_redirect"
    assert len(c.vuln_logger.logged) == 1
    assert ldb.evidence and ldb.evidence[0]["evidence_type"].startswith("open_redirect.")


def test_open_redirect_no_fp_same_site():
    def app(v):
        return _Resp(302, {"Location": "/dashboard"})   # ignores the payload
    c = _crawler(app)
    assert c._open_redirect_context_scan(_EP, _PARAM) is False
    assert c.results["vulnerability_test_results"] == []


def test_open_redirect_no_fp_reflecting_body():
    def app(v):
        return _Resp(200, {}, f"<p>go to {v}</p>")   # canary only echoed in body
    c = _crawler(app)
    assert c._open_redirect_context_scan(_EP, _PARAM) is False


# ---- CRLF -------------------------------------------------------------------

_CRLF_EP = {"url": "http://t/set", "method": "GET",
            "parameters": [{"name": "lang", "value": "en"}]}
_CRLF_PARAM = {"name": "lang", "value": "en"}


def test_crlf_confirmed_and_recorded():
    ldb = _LDB()

    def app(v):
        # Server reflects CR/LF unsanitised -> injected Set-Cookie appears.
        if f"{MARKER}=injected" in v or f"x-{MARKER}" in v.lower():
            return _Resp(200, {"Set-Cookie": f"{MARKER}=injected", "Content-Type": "text/html"})
        return _Resp(200, {"Content-Type": "text/html"})
    c = _crawler(app, param="lang", learning_db=ldb, scan_id=4)
    assert c._crlf_context_scan(_CRLF_EP, _CRLF_PARAM) is True
    rec = c.results["vulnerability_test_results"][0]
    assert rec["vulnerability_type"] == "crlf"
    assert ldb.evidence and ldb.evidence[0]["evidence_type"].startswith("crlf.")


def test_crlf_no_fp_when_sanitised():
    def app(v):
        return _Resp(200, {"Content-Type": "text/html", "Set-Cookie": "session=x"})
    c = _crawler(app, param="lang")
    assert c._crlf_context_scan(_CRLF_EP, _CRLF_PARAM) is False


def test_both_skip_circuit_broken():
    c = _crawler(lambda v: _Resp(302, {"Location": f"https://{CANARY}/"}))
    c._url_circuit_broken = {"http://t/go"}
    assert c._open_redirect_context_scan(_EP, _PARAM) is False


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
