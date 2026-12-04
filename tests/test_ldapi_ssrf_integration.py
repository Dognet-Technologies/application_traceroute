"""Offline integration tests for SmartCrawler._ldapi_context_scan and
._ssrf_context_scan. Each confirms on a vulnerable app and records nothing on a
clean/reflecting app. Offline (SmartCrawler.__new__).
"""

import urllib.parse

from core.crawler.smart_vuln_crawler2 import SmartCrawler

_BASE = "A" * 1000


class _Resp:
    def __init__(self, text):
        self.text = text
        self.content = text.encode()
        self.status_code = 200

        class _Req:
            headers = {"User-Agent": "t"}
        self.request = _Req()


class _Session:
    def __init__(self, app, param="q"):
        self.app = app
        self.param = param

    def _val(self, url, data):
        if data and self.param in data:
            return data[self.param]
        qs = urllib.parse.urlparse(url).query
        return urllib.parse.parse_qs(qs).get(self.param, [""])[-1]

    def get(self, url, **k):
        return _Resp(self.app(self._val(url, None)))

    def post(self, url, data=None, json=None, **k):
        return _Resp(self.app(self._val(url, json if json is not None else data)))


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


def _crawler(app, learning_db=None, scan_id=None, param="q"):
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


_EP = {"url": "http://t/x?q=1", "method": "GET", "parameters": [{"name": "q", "value": "1"}]}
_PARAM = {"name": "q", "value": "1"}


def test_ldapi_scan_confirms_error_and_records():
    ldb = _LDB()

    def app(v):
        return "javax.naming.directory.InvalidSearchFilterException" if (")" in v or "(" in v) else _BASE
    c = _crawler(app, learning_db=ldb, scan_id=1)
    assert c._ldapi_context_scan(_EP, _PARAM) is True
    rec = c.results["vulnerability_test_results"][0]
    assert rec["vulnerability_type"] == "ldapi" and rec["context"] == "error-based"
    assert ldb.evidence and ldb.evidence[0]["evidence_type"] == "ldapi.error-based"


def test_ldapi_scan_no_fp_on_reflecting():
    c = _crawler(lambda v: f"q={v} " + "p" * 1000)
    assert c._ldapi_context_scan(_EP, _PARAM) is False


def test_ssrf_scan_confirms_metadata_and_records():
    ldb = _LDB()

    def app(v):
        if "169.254.169.254" in v:
            return "ami-0123456789abcdef0 instance i-0abc123def4567890"
        return _BASE
    c = _crawler(app, learning_db=ldb, scan_id=2)
    assert c._ssrf_context_scan(_EP, _PARAM) is True
    rec = c.results["vulnerability_test_results"][0]
    assert rec["vulnerability_type"] == "ssrf" and rec["context"] == "cloud-metadata"
    assert ldb.evidence and ldb.evidence[0]["evidence_type"] == "ssrf.cloud-metadata"


def test_ssrf_scan_no_fp_on_clean():
    c = _crawler(lambda v: _BASE)
    assert c._ssrf_context_scan(_EP, _PARAM) is False
    assert c.results["vulnerability_test_results"] == []


def test_scans_skip_circuit_broken():
    c = _crawler(lambda v: "ami-0123456789abcdef0")
    c._url_circuit_broken = {"http://t/x?q=1"}
    assert c._ssrf_context_scan(_EP, _PARAM) is False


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
