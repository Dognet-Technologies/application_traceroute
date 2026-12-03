"""Offline integration tests for SmartCrawler._sqli_context_scan.

Proves the technique-aware SQLi path is wired: it builds the inject closure,
drives probe_and_confirm_sqli, records a finding (with technique sub-type +
learning_db evidence) on a vulnerable app, and records NOTHING on a clean /
reflecting app (no false positive) — all offline (SmartCrawler.__new__).
"""

import urllib.parse

from core.crawler.smart_vuln_crawler2 import SmartCrawler

_MYSQL_ERR = ("Warning: You have an error in your SQL syntax; check the manual "
              "that corresponds to your MySQL server version near ''' at line 1")
_BASE = "<html>" + "product " * 40 + "</html>"


class _Resp:
    def __init__(self, text):
        self.text = text
        self.content = text.encode()
        self.status_code = 200

        class _Req:
            headers = {"User-Agent": "t"}
        self.request = _Req()


class _Session:
    def __init__(self, app, param="cat"):
        self.app = app
        self.param = param

    def _val(self, url, data):
        if data and self.param in data:
            return data[self.param]
        q = urllib.parse.urlparse(url).query
        # Real servers (and the duplicate-param construction the crawler uses:
        # "?cat=1" + "&cat=<payload>") take the LAST occurrence.
        return urllib.parse.parse_qs(q).get(self.param, [""])[-1]

    def get(self, url, **k):
        return _Resp(self.app(self._val(url, None)))

    def post(self, url, data=None, json=None, **k):
        # JSON-body POST (requests passes json=): read the injected field from it.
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


def _crawler(app, learning_db=None, scan_id=None, param="cat"):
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


_EP = {"url": "http://t/listproducts.php?cat=1", "method": "GET",
       "parameters": [{"name": "cat", "value": "1"}]}
_PARAM = {"name": "cat", "value": "1"}


def test_scan_confirms_error_based_and_records():
    ldb = _LDB()

    def app(v):
        return _MYSQL_ERR if v.count("'") % 2 == 1 else _BASE
    c = _crawler(app, learning_db=ldb, scan_id=7)
    assert c._sqli_context_scan(_EP, _PARAM) is True
    rec = c.results["vulnerability_test_results"][0]
    assert rec["vulnerability_type"] == "sqli"
    assert rec["context"] == "error-based"
    assert rec["dbms"] == "mysql"
    assert len(c.vuln_logger.logged) == 1
    assert ldb.evidence and ldb.evidence[0]["evidence_type"] == "sqli.error-based"


def test_scan_no_fp_on_clean_app():
    c = _crawler(lambda v: _BASE)
    assert c._sqli_context_scan(_EP, _PARAM) is False
    assert c.results["vulnerability_test_results"] == []


def test_scan_no_fp_on_reflecting_app():
    # Reflects the payload, constant-ish length, never errors -> no finding.
    c = _crawler(lambda v: f"<html>you searched: {v} " + "pad " * 40 + "</html>")
    assert c._sqli_context_scan(_EP, _PARAM) is False


_LOGIN_FAIL = '{"status":"error","error":"Invalid email or password."}'
_LOGIN_OK = '{"authentication":{"token":"eyJ0eXAiOiJKV1QiLCJhbGci"}}'
_JSON_LOGIN_EP = {"url": "http://t/rest/user/login", "method": "POST",
                  "body_type": "json",
                  "parameters": [{"name": "email", "value": "a@b.c"},
                                 {"name": "password", "value": "x"}]}


def test_scan_json_body_auth_bypass():
    # Modern JSON API: the crawler must POST a JSON body and detect the login
    # auth-bypass (fail -> token) on the injected `email` field.
    def app(email):
        taut = any(s in (email or "") for s in ("OR 1=1", "OR '1'='1", "'--"))
        return _LOGIN_OK if taut else _LOGIN_FAIL
    c = _crawler(app, param="email")
    assert c._sqli_context_scan(_JSON_LOGIN_EP, {"name": "email", "value": "a@b.c"}) is True
    rec = c.results["vulnerability_test_results"][0]
    assert rec["vulnerability_type"] == "sqli"
    assert rec["context"] == "auth-bypass"


def test_scan_skips_circuit_broken():
    c = _crawler(lambda v: _MYSQL_ERR)
    c._url_circuit_broken = {"http://t/listproducts.php?cat=1"}
    assert c._sqli_context_scan(_EP, _PARAM) is False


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
