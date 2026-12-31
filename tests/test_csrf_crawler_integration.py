"""Offline integration tests for the isolated CSRF final phase.

Proves the wiring: _register_csrf_candidate collects only state-changing
endpoints (deduped/capped), and _finalize_csrf replays each action WITHOUT its
token and from a cross-site Origin, recording a finding on a CSRF-vulnerable app
and NOTHING on a protected one — all offline (SmartCrawler.__new__).
"""

from core.crawler.smart_vuln_crawler2 import SmartCrawler


class _Resp:
    def __init__(self, text, status=200):
        self.text = text
        self.content = text.encode()
        self.status_code = status

        class _Req:
            headers = {"User-Agent": "t"}
        self.request = _Req()


class _AppSession:
    """Fake requests.Session: routes .request() through an app(data, headers)."""
    def __init__(self, app):
        self.app = app
        self.cookies = {}
        self.headers = {}

    def request(self, method, url, data=None, headers=None, **k):
        status, body = self.app(data or {}, headers or {})
        return _Resp(body, status)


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


def _crawler(app):
    c = SmartCrawler.__new__(SmartCrawler)
    c.rate_limiter = _Noop()
    c.performance_monitor = _Noop()
    c.session = _AppSession(app)
    c.results = {"vulnerability_test_results": []}
    c.vuln_logger = _Logger()
    c.verbose = False
    c.learning_db = None
    c.scan_id = None
    c.http_timeout = 5
    c._csrf_candidates = []
    c._csrf_candidate_keys = set()
    return c


_TOKEN_PARAMS = {"csrf_token": "abc123", "amount": "100", "to": "mallory"}


def _candidate():
    return {"url": "http://t/transfer", "method": "POST",
            "params": dict(_TOKEN_PARAMS), "param": "amount"}


# ---- candidate collection ---------------------------------------------------

def test_register_only_state_changing():
    c = _crawler(lambda d, h: (200, "ok"))
    c._register_csrf_candidate({"url": "http://t/page", "method": "GET",
                                "parameters": [{"name": "q"}]})
    assert c._csrf_candidates == []            # GET is not a forged action
    c._register_csrf_candidate({"url": "http://t/transfer", "method": "POST",
                                "parameters": [{"name": "amount", "value": "1"}]})
    assert len(c._csrf_candidates) == 1
    # dedup by (url, method)
    c._register_csrf_candidate({"url": "http://t/transfer", "method": "POST",
                                "parameters": [{"name": "amount", "value": "1"}]})
    assert len(c._csrf_candidates) == 1


# ---- confirmation -----------------------------------------------------------

def test_finalize_confirms_vulnerable_app():
    # Vulnerable: the action succeeds no matter the token/origin.
    def app(data, headers):
        return 200, '{"success": true, "id": 7}'
    c = _crawler(app)
    c._csrf_candidates = [_candidate()]
    c._finalize_csrf()
    recs = c.results["vulnerability_test_results"]
    assert len(recs) == 1
    assert recs[0]["vulnerability_type"] == "csrf"
    assert recs[0]["context"] == "no-token-cross-origin"
    assert len(c.vuln_logger.logged) == 1


def test_finalize_no_fp_on_protected_app():
    # Protected: a request lacking the token OR carrying a foreign Origin is
    # rejected; only the legit (token + same origin) request succeeds.
    def app(data, headers):
        if "csrf_token" not in data or headers.get("Origin"):
            return 403, "CSRF token missing or invalid"
        return 200, '{"success": true}'
    c = _crawler(app)
    c._csrf_candidates = [_candidate()]
    c._finalize_csrf()
    assert c.results["vulnerability_test_results"] == []
    assert c.vuln_logger.logged == []


def test_finalize_no_confirm_when_legit_action_fails():
    # Stale/consumed token -> even the legit baseline doesn't succeed -> the
    # forged requests are never sent and nothing is confirmed.
    def app(data, headers):
        return 200, "<html>nothing actionable here</html>"
    c = _crawler(app)
    c._csrf_candidates = [_candidate()]
    c._finalize_csrf()
    assert c.results["vulnerability_test_results"] == []


def test_finalize_noop_without_candidates():
    c = _crawler(lambda d, h: (200, '{"success": true}'))
    c._finalize_csrf()
    assert c.results["vulnerability_test_results"] == []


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
