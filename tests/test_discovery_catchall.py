"""Soft-404 / catch-all calibration nella discovery (anti endpoint-fantasma).

FP live (Juice Shop SPA): ogni path → 200 identico 9984B → 526 'Found endpoint'
fantasma che bruciano il budget. La calibrazione proba path casuali inesistenti:
se rispondono come 'trovati' con la stessa Content-Length, quella firma è il
catch-all e i match vengono scartati. Se i path casuali danno 404/errore o
risposte diverse → nessun filtro (conservativo).
"""

from core.crawler.smart_vuln_crawler2 import SmartCrawler


class _Resp:
    def __init__(self, status, length=None):
        self.status_code = status
        self.headers = {'Content-Length': length} if length is not None else {}


class _Session:
    """head() restituisce le risposte da una lista, una per chiamata."""
    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = 0

    def head(self, url, **kwargs):
        self.calls += 1
        return self._responses.pop(0)


def _crawler(responses):
    c = SmartCrawler.__new__(SmartCrawler)
    c.session = _Session(responses)
    c.target_url = "http://t"
    c.verbose = False
    c._catchall = None
    return c


# ---- _calibrate_catchall ----------------------------------------------------

def test_calibrate_detects_catchall_spa():
    c = _crawler([_Resp(200, '9984'), _Resp(200, '9984')])
    c._calibrate_catchall()
    assert c._catchall == {'status': 200, 'length': '9984'}


def test_calibrate_no_catchall_on_real_404():
    c = _crawler([_Resp(404), _Resp(404)])
    c._calibrate_catchall()
    assert c._catchall is None


def test_calibrate_no_catchall_when_lengths_differ():
    # path casuali con lunghezze diverse → non è una pagina-tappeto stabile
    c = _crawler([_Resp(200, '100'), _Resp(200, '200')])
    c._calibrate_catchall()
    assert c._catchall is None


def test_calibrate_no_catchall_on_head_error():
    class _Boom:
        def head(self, *a, **k):
            raise ConnectionError("boom")
    c = SmartCrawler.__new__(SmartCrawler)
    c.session = _Boom()
    c.target_url = "http://t"
    c.verbose = False
    c._catchall = None
    c._calibrate_catchall()
    assert c._catchall is None


# ---- _is_catchall_response --------------------------------------------------

def test_is_catchall_matches_signature():
    c = _crawler([])
    c._catchall = {'status': 200, 'length': '9984'}
    assert c._is_catchall_response(200, '9984') is True        # pagina-tappeto
    assert c._is_catchall_response(200, '512') is False        # stesso status, altra len (reale)
    assert c._is_catchall_response(500, '9984') is False       # status diverso (reale)
    assert c._is_catchall_response(200, None) is False         # len assente → non si sopprime


def test_is_catchall_false_without_calibration():
    c = _crawler([])
    c._catchall = None
    assert c._is_catchall_response(200, '9984') is False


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
