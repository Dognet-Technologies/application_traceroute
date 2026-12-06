"""A1/A2 — il BypassValidator conferma un bypass solo se RECUPERA la risorsa
protetta: 2xx con contenuto (200/203/206), non soft-block, non homepage/catch-all,
non body vuoto. 201/202/204 (creazione/accettazione/no-content) e il catch-all SPA
(index.html su rotte ignote) NON confermano — erano gli 8/8 FP provati live su
Juice Shop (POST /api/users→201, OPTIONS→204, /api/../users→200 index.html)."""

import hashlib
import re

from core.traceroute.application_traceroute_v4 import (
    BypassValidator,
    _response_matches_homepage,
)


class _Resp:
    def __init__(self, status, body=b'', headers=None, text=None):
        self.status_code = status
        self.content = body
        self.headers = headers or {}
        self.text = text if text is not None else body.decode('utf-8', 'ignore')


def _fingerprint(body: bytes) -> dict:
    stripped = re.sub(rb'\s+', b' ', body)
    return {
        'body_hash': hashlib.md5(body).hexdigest(),
        'body_hash_stripped': hashlib.md5(stripped).hexdigest(),
        'content_length': len(body),
    }


_INDEX = b'<html><body>' + b'x' * 9970 + b'</body></html>'   # ~9984B, la homepage/catch-all
_REAL = b'{"users":[{"id":1,"email":"admin@juice.sh"}]}'      # risorsa protetta vera


def _validator():
    return BypassValidator([], session=None, homepage_fingerprint=_fingerprint(_INDEX))


def test_200_with_protected_resource_confirms():
    assert _validator()._response_confirms_bypass(_Resp(200, _REAL)) is True


def test_201_created_does_not_confirm():
    # POST /api/users → 201: registrazione, non recupero della risorsa negata.
    assert _validator()._response_confirms_bypass(_Resp(201, _REAL)) is False


def test_204_no_content_does_not_confirm():
    assert _validator()._response_confirms_bypass(_Resp(204, b'')) is False


def test_catchall_homepage_200_does_not_confirm():
    # /api/../users → 200 index.html (catch-all SPA): NON è un bypass.
    assert _validator()._response_confirms_bypass(_Resp(200, _INDEX)) is False


def test_empty_200_does_not_confirm():
    assert _validator()._response_confirms_bypass(_Resp(200, b'')) is False


def test_soft_block_200_does_not_confirm():
    r = _Resp(200, _REAL, headers={'cf-mitigated': 'challenge'})
    assert _validator()._response_confirms_bypass(r) is False


def test_4xx_does_not_confirm():
    assert _validator()._response_confirms_bypass(_Resp(400, b'bad request')) is False


def test_without_fingerprint_real_200_still_confirms():
    # Senza fingerprint non c'è guard catch-all, ma 200+contenuto resta valido.
    bv = BypassValidator([], session=None, homepage_fingerprint=None)
    assert bv._response_confirms_bypass(_Resp(200, _REAL)) is True


def test_matches_homepage_exact_and_length_and_none():
    fp = _fingerprint(_INDEX)
    assert _response_matches_homepage(_INDEX, fp) is True            # esatto
    assert _response_matches_homepage(_INDEX + b'  \n', fp) is True  # entro 2% / stripped
    assert _response_matches_homepage(_REAL, fp) is False            # risorsa reale
    assert _response_matches_homepage(_INDEX, None) is False         # nessun fingerprint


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
