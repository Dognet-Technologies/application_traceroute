"""Offline integration tests for SmartCrawler._ssti_context_scan.

Proves the engine-aware SSTI path is wired: it builds the inject closure, drives
probe_and_confirm_ssti, records a finding (technique + engine + learning_db
evidence) on a template-injectable app, and records NOTHING on a clean app or a
SQL-500 app (the live Juice Shop FP) — all offline (SmartCrawler.__new__).
"""

import urllib.parse

from core.crawler.smart_vuln_crawler2 import SmartCrawler

_BASE = "<html>" + "content " * 30 + "</html>"


class _Resp:
    def __init__(self, text):
        self.text = text
        self.content = text.encode()
        self.status_code = 200

        class _Req:
            headers = {"User-Agent": "t"}
        self.request = _Req()


class _Session:
    def __init__(self, app, param="name"):
        self.app = app
        self.param = param

    def _val(self, url, data):
        if data and self.param in data:
            return data[self.param]
        q = urllib.parse.urlparse(url).query
        return urllib.parse.parse_qs(q).get(self.param, [""])[-1]

    def get(self, url, **k):
        return _Resp(self.app(self._val(url, None)))

    def post(self, url, data=None, json=None, **k):
        src = json if json is not None else data
        return _Resp(self.app(self._val(url, src)))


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


def _crawler(app, learning_db=None, scan_id=None, param="name"):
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


_EP = {"url": "http://t/page", "method": "GET",
       "parameters": [{"name": "name", "value": "x"}]}
_PARAM = {"name": "name", "value": "x"}


def test_scan_confirms_jinja2_and_records():
    ldb = _LDB()

    def app(v):
        if v == "{{49163*49163}}":
            return "2417000569"
        if v == "{{7*'7'}}":
            return "7777777"
        return f"<p>{v}</p>"
    c = _crawler(app, learning_db=ldb, scan_id=5)
    assert c._ssti_context_scan(_EP, _PARAM) is True
    rec = c.results["vulnerability_test_results"][0]
    assert rec["vulnerability_type"] == "ssti"
    assert rec["context"] == "arithmetic-eval"
    assert rec["engine"] == "jinja2/nunjucks"
    assert len(c.vuln_logger.logged) == 1
    assert ldb.evidence and ldb.evidence[0]["evidence_type"] == "ssti.arithmetic-eval"


def test_scan_no_fp_on_clean_app():
    c = _crawler(lambda v: _BASE)
    assert c._ssti_context_scan(_EP, _PARAM) is False
    assert c.results["vulnerability_test_results"] == []


def test_scan_no_fp_on_sql_500_app():
    # Live Juice Shop FP: {{7*'7'}} broke the SQL query -> 500 SQLITE_ERROR.
    def app(v):
        return '<title>Error: SQLITE_ERROR: near "x": syntax error</title>'
    c = _crawler(app)
    assert c._ssti_context_scan(_EP, _PARAM) is False


def test_scan_no_fp_on_reflecting_app():
    c = _crawler(lambda v: f"<p>you typed {v}</p>")
    assert c._ssti_context_scan(_EP, _PARAM) is False


def test_scan_skips_circuit_broken():
    c = _crawler(lambda v: "2417000569")
    c._url_circuit_broken = {"http://t/page"}
    assert c._ssti_context_scan(_EP, _PARAM) is False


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
