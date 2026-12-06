"""Q3 — Content-Type Confusion: classificazione (no FP come A1), generatore
dedicato (conserva l'header Content-Type) e handler nel crawler.

Prima: POST con Content-Type vario → 201 (registrazione) classificato come
bypass (34 FP), e il fallback generico perdeva l'header. Ora: confermato solo
se RECUPERA la risorsa (200 contenuto, non catch-all); generatore + handler
dedicati preservano il Content-Type."""

from core.traceroute.application_traceroute_v4 import BypassGenerator, DiscrepancyTester
from core.crawler.smart_vuln_crawler2 import BypassManager


# ---- fakes --------------------------------------------------------------
class _Resp:
    def __init__(self, status, body=b''):
        self.status_code = status
        self.content = body
        self.headers = {}
        self.text = body.decode('utf-8', 'ignore')


class _Session:
    def __init__(self, resp):
        self._resp = resp

    def post(self, url, headers=None, data=None, timeout=None):
        return self._resp


def _tester(resp):
    t = DiscrepancyTester.__new__(DiscrepancyTester)
    t.session = _Session(resp)
    t.forbidden_endpoint = "http://h/api/users"
    t.discrepancies = []
    t._homepage_fingerprint = None   # nessun catch-all nel fake
    return t


# ---- classificazione (A1 applicata al Content-Type) ---------------------
def test_post_201_is_not_a_bypass():
    # POST crea (registrazione) → 201: NON è recupero della risorsa protetta.
    t = _tester(_Resp(201, b'{"created":true}'))
    t.test_content_type_confusion()
    assert t.discrepancies == []


def test_204_is_not_a_bypass():
    t = _tester(_Resp(204, b''))
    t.test_content_type_confusion()
    assert t.discrepancies == []


def test_200_with_protected_content_is_confirmed_and_carries_header():
    t = _tester(_Resp(200, b'{"users":[' + b'x' * 300 + b']}'))
    t.test_content_type_confusion()
    assert t.discrepancies, "un 200 con contenuto reale deve confermare"
    d = t.discrepancies[0]
    assert d['type'] == 'Content-Type Confusion'
    assert d['method'] == 'POST'
    assert 'Content-Type' in d['headers']        # header conservato per riprodurre
    assert d['is_confirmed_bypass'] is True


# ---- generatore dedicato ------------------------------------------------
def test_generator_preserves_content_type_header():
    disc = {
        'type': 'Content-Type Confusion',
        'content_type': 'text/plain',
        'headers': {'Content-Type': 'text/plain'},
        'method': 'POST',
        'forbidden_url': 'http://h/api/users',
        'is_confirmed_bypass': True,
    }
    bg = BypassGenerator([disc], {}, 'http://h/api/users')
    bg._generate_content_type_bypass(disc)
    assert len(bg.bypasses) == 1
    b = bg.bypasses[0]
    assert b['type'] == 'Content-Type Confusion'
    assert b['method'] == 'POST'
    assert b['headers'].get('Content-Type') == 'text/plain'   # NON perso (vs generico)


# ---- handler nel crawler ------------------------------------------------
def test_crawler_handler_sets_content_type_and_method():
    bm = BypassManager()
    bypass = {
        'type': 'Content-Type Confusion',
        'target': 'http://h/api/users',
        'method': 'POST',
        'content_type': 'text/plain',
        'headers': {'Content-Type': 'text/plain'},
    }
    params = bm.apply_bypass_to_request('http://h/api/users', bypass)
    assert params is not None
    assert params['method'] == 'POST'
    assert params['headers'].get('Content-Type') == 'text/plain'
    assert params['url'] == 'http://h/api/users'


if __name__ == "__main__":
    import sys
    mod = sys.modules[__name__]
    tests = [getattr(mod, n) for n in dir(mod) if n.startswith("test_")]
    fails = 0
    for t in tests:
        try:
            t()
        except AssertionError as e:
            fails += 1
            print(f"FAIL {t.__name__}: {e}")
    print(f"\n{len(tests) - fails}/{len(tests)} passed")
    sys.exit(1 if fails else 0)
