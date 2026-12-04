"""Offline integration tests for SmartCrawler._lfi_context_scan.

Proves the technique-aware LFI path is wired: builds the inject closure, drives
probe_and_confirm_lfi, records a finding (technique + target file + learning_db
evidence) on a file-read app, and records NOTHING on a clean / reflecting app or
a "Warning...include" page (the ikea FP) — all offline (SmartCrawler.__new__).
"""

import urllib.parse

from core.crawler.smart_vuln_crawler2 import SmartCrawler

_PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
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
    def __init__(self, app, param="file"):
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


def _crawler(app, learning_db=None, scan_id=None, param="file"):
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


_EP = {"url": "http://t/view", "method": "GET",
       "parameters": [{"name": "file", "value": "home"}]}
_PARAM = {"name": "file", "value": "home"}


def test_scan_confirms_file_read_and_records():
    ldb = _LDB()

    def app(v):
        return f"<pre>{_PASSWD}</pre>" if "etc/passwd" in v or "etc%2fpasswd" in v else _BASE
    c = _crawler(app, learning_db=ldb, scan_id=9)
    assert c._lfi_context_scan(_EP, _PARAM) is True
    rec = c.results["vulnerability_test_results"][0]
    assert rec["vulnerability_type"] == "lfi"
    assert rec["context"] == "file-read"
    assert rec["target_file"] == "/etc/passwd"
    assert len(c.vuln_logger.logged) == 1
    assert ldb.evidence and ldb.evidence[0]["evidence_type"] == "lfi.file-read"


def test_scan_no_fp_on_clean_app():
    c = _crawler(lambda v: _BASE)
    assert c._lfi_context_scan(_EP, _PARAM) is False
    assert c.results["vulnerability_test_results"] == []


def test_scan_no_fp_on_reflecting_app():
    c = _crawler(lambda v: f"<p>requested {v}</p>")
    assert c._lfi_context_scan(_EP, _PARAM) is False


def test_scan_no_fp_on_warning_include_page():
    # ikea FP class: loose "Warning...include" token is not file content.
    page = "<html>Warning: page may include content; DocumentRoot /var/www</html>"
    c = _crawler(lambda v: page)
    assert c._lfi_context_scan(_EP, _PARAM) is False


def test_scan_skips_circuit_broken():
    c = _crawler(lambda v: f"<pre>{_PASSWD}</pre>")
    c._url_circuit_broken = {"http://t/view"}
    assert c._lfi_context_scan(_EP, _PARAM) is False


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
