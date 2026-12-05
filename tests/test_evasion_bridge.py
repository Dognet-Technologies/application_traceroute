"""Tests for the on-demand WAF-evasion bridge (#49 / F2).

Two parts:
- core.fusion.evasion.EvasionProvider: gating su blocco-WAF, budget,
  caching per stack_signature, engine seam iniettabile (niente rete/traceroute).
- SmartCrawler._ensure_evasion_for: once-per-endpoint, merge nel bypass_manager,
  no-op senza provider. (La RICONFERMA è garantita altrove: test_single_payload
  conferma solo se il motore context conferma — evasion ≠ conferma.)
"""

from core.fusion.scan_context import ScanContext
from core.fusion.evasion import EvasionProvider, is_waf_block
from core.crawler.smart_vuln_crawler2 import SmartCrawler

_STACK = {'layers': [{'type': 'WAF', 'component': 'cloudflare_waf'},
                     {'type': 'BACKEND', 'component': 'nginx'}]}
_BP = [{'type': 'nested-encoding', 'target': 'http://t/x%2e', 'validated': True, 'method': 'GET'}]


class _Resp:
    def __init__(self, status, text=""):
        self.status_code = status
        self.text = text


class _Session:
    def __init__(self, resp):
        self._resp = resp
        self.calls = 0

    def get(self, url, **k):
        self.calls += 1
        return self._resp


# ---- is_waf_block -----------------------------------------------------------

def test_waf_block_status_plus_known_waf():
    assert is_waf_block(403, "whatever", "cloudflare_waf") is True


def test_waf_block_status_plus_body_marker_without_known_waf():
    assert is_waf_block(403, "Attention Required! Cloudflare", None) is True


def test_not_waf_block_authz_403_no_marker():
    assert is_waf_block(403, "Please log in to continue", None) is False


def test_not_waf_block_non_block_status():
    assert is_waf_block(200, "cf-ray: abc", "cloudflare_waf") is False


def test_vendor_markers_f5_fortinet_barracuda(  ):
    # F5-C: marker per-vendor arricchiti → blocco riconosciuto senza waf_present
    assert is_waf_block(403, "The requested URL was rejected. Support ID: 99", None) is True
    assert is_waf_block(403, "Powered by Fortinet", None) is True
    assert is_waf_block(406, "Barracuda Networks", None) is True


def test_authz_403_still_not_waf():
    # i marker arricchiti non devono trasformare un 403 di autorizzazione in WAF
    assert is_waf_block(403, "You must log in to access this page", None) is False


# ---- EvasionProvider.derive_for --------------------------------------------

def _provider(ctx, session, runner):
    return EvasionProvider(ctx, "http://t", session=session, engine_runner=runner)


def test_derive_on_waf_block_caches_and_returns():
    ctx = ScanContext.from_stack("http://t", _STACK, evasion_budget=5)
    runner = lambda target, ep, sess, stack: list(_BP)
    prov = _provider(ctx, _Session(_Resp(403, "blocked")), runner)
    out = prov.derive_for("http://t/admin")
    assert out == _BP
    assert ctx.cached_bypasses() == _BP          # cached under stack_signature


def test_no_derive_when_not_waf_block():
    ctx = ScanContext.from_stack("http://t", {'layers': []}, evasion_budget=5)  # waf_present=None
    called = {'n': 0}
    def runner(*a):
        called['n'] += 1
        return _BP
    prov = _provider(ctx, _Session(_Resp(403, "please log in")), runner)
    assert prov.derive_for("http://t/admin") == []
    assert called['n'] == 0                       # engine mai invocato


def test_budget_exhausted_blocks_derivation():
    ctx = ScanContext.from_stack("http://t", _STACK, evasion_budget=1)
    sess = _Session(_Resp(403, "blocked"))
    prov = _provider(ctx, sess, lambda *a: list(_BP))
    assert prov.derive_for("http://t/a")          # consuma l'unico budget
    assert prov.derive_for("http://t/b") == []    # budget esaurito → nessuna probe
    # la seconda non deve nemmeno probare la rete oltre la prima
    assert sess.calls == 1


# ---- F3: feedback learning_db esiti bypass per stack_sig --------------------

class _FakeLDB:
    def __init__(self):
        self.calls = []

    def record_bypassability(self, scan_id, error_type, stack_sig, bypassed):
        self.calls.append((scan_id, error_type, stack_sig, bypassed))


def _prov_ldb(ctx, ldb, runner):
    return EvasionProvider(ctx, "http://t", session=_Session(_Resp(403, "blocked")),
                           engine_runner=runner, learning_db=ldb)


def test_evasion_records_bypassed_true_on_success():
    ldb = _FakeLDB()
    ctx = ScanContext.from_stack("http://t", _STACK, scan_id=7, evasion_budget=5)
    _prov_ldb(ctx, ldb, lambda *a: list(_BP)).derive_for("http://t/admin")
    assert ldb.calls == [(7, 'waf_block', ctx.stack_signature, True)]


def test_evasion_records_bypassed_false_on_no_bypass():
    ldb = _FakeLDB()
    ctx = ScanContext.from_stack("http://t", _STACK, scan_id=7, evasion_budget=5)
    _prov_ldb(ctx, ldb, lambda *a: []).derive_for("http://t/admin")
    assert ldb.calls == [(7, 'waf_block', ctx.stack_signature, False)]


def test_evasion_no_record_without_scan_id():
    ldb = _FakeLDB()
    ctx = ScanContext.from_stack("http://t", _STACK, evasion_budget=5)   # scan_id None
    _prov_ldb(ctx, ldb, lambda *a: list(_BP)).derive_for("http://t/admin")
    assert ldb.calls == []                                               # niente scan_id → no-op


def test_evasion_derivation_timeout_abandons():
    # Contro un WAF reale la pipeline sync può correre a lungo: un timeout
    # wall-clock deve abbandonare (niente bypass) e NON appendere il crawler.
    import time
    ldb = _FakeLDB()
    ctx = ScanContext.from_stack("http://t", _STACK, scan_id=7, evasion_budget=5)

    def slow(*a):
        time.sleep(2)
        return list(_BP)

    prov = EvasionProvider(ctx, "http://t", session=_Session(_Resp(403, "blocked")),
                           engine_runner=slow, learning_db=ldb, derive_timeout=0.2)
    assert prov.derive_for("http://t/admin") == []          # abbandonato per timeout
    assert ldb.calls == [(7, 'waf_block', ctx.stack_signature, False)]


# ---- crawler hook: _ensure_evasion_for -------------------------------------

class _FakeProvider:
    def __init__(self, bypasses):
        self.bypasses = bypasses
        self.calls = 0
        self.seen = []

    def derive_for(self, endpoint):
        self.calls += 1
        self.seen.append(endpoint)
        return list(self.bypasses)


def _crawler():
    import threading
    c = SmartCrawler.__new__(SmartCrawler)
    c.evasion_provider = None
    c._evasion_derived = set()
    c._evasion_lock = threading.Lock()
    c.bypass_manager = None
    c.verbose = False
    return c


def test_hook_noop_without_provider():
    c = _crawler()
    assert c._ensure_evasion_for({'url': "http://t/a"}, "sqli") is False
    assert c.bypass_manager is None


def test_hook_derives_once_per_endpoint_and_merges():
    # Il crawler passa un dict endpoint {'url': ...}, non una stringa: va
    # normalizzato (regressione: unhashable type 'dict' su endpoint dict).
    c = _crawler()
    prov = _FakeProvider(_BP)
    c.evasion_provider = prov
    assert c._ensure_evasion_for({'url': "http://t/a"}, "sqli") is True
    assert c.bypass_manager is not None
    assert c.bypass_manager.validated_bypasses == _BP
    assert prov.seen == ["http://t/a"]            # provider riceve la STRINGA url
    # seconda volta stesso endpoint → non ri-deriva (guard per-url)
    assert c._ensure_evasion_for({'url': "http://t/a"}, "sqli") is False
    assert prov.calls == 1


def test_hook_accepts_plain_string_endpoint():
    c = _crawler()
    prov = _FakeProvider(_BP)
    c.evasion_provider = prov
    assert c._ensure_evasion_for("http://t/a", "sqli") is True
    assert prov.seen == ["http://t/a"]


def test_hook_noop_on_endpoint_without_url():
    c = _crawler()
    prov = _FakeProvider(_BP)
    c.evasion_provider = prov
    assert c._ensure_evasion_for({'method': 'GET'}, "sqli") is False  # niente 'url'
    assert prov.calls == 0
    assert c.bypass_manager is None


def test_hook_empty_derivation_no_change():
    c = _crawler()
    c.evasion_provider = _FakeProvider([])
    assert c._ensure_evasion_for({'url': "http://t/a"}, "sqli") is False
    assert c.bypass_manager is None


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
