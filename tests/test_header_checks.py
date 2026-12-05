"""Analisi passiva security header (F4). Funzione pura, nessuna rete."""

from core.fusion.header_checks import analyze_security_headers

# una risposta reale minima senza header di sicurezza
_BARE = {'Content-Type': 'text/html'}

_GOOD = {
    'Content-Type': 'text/html',
    'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'",
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'camera=(), microphone=()',
}


def test_none_returns_empty():
    assert analyze_security_headers(None) == []


def test_empty_returns_empty():
    # dict vuoto = fetch non riuscita → nessuna analisi (graceful)
    assert analyze_security_headers({}) == []


def test_bare_response_flags_core_missing():
    hdrs = {f['header'] for f in analyze_security_headers(_BARE)}
    for expected in ('content-security-policy', 'strict-transport-security',
                     'x-content-type-options', 'x-frame-options',
                     'referrer-policy', 'permissions-policy'):
        assert expected in hdrs


def test_well_configured_has_no_findings():
    # tutti presenti + CSP con frame-ancestors (copre x-frame-options) → pulito
    assert analyze_security_headers(_GOOD) == []


def test_case_insensitive_header_keys():
    lower = {k.lower(): v for k, v in _GOOD.items()}
    assert analyze_security_headers(lower) == []


def test_weak_hsts_flagged():
    h = dict(_GOOD, **{'Strict-Transport-Security': 'max-age=100'})
    f = analyze_security_headers(h)
    assert any(x['header'] == 'strict-transport-security' and 'basso' in x['issue']
               for x in f)


def test_xfo_not_flagged_when_csp_frame_ancestors():
    # _GOOD non ha X-Frame-Options ma la CSP ha frame-ancestors → niente finding XFO
    assert not any(x['header'] == 'x-frame-options'
                   for x in analyze_security_headers(_GOOD))


def test_info_leak_headers_flagged():
    h = dict(_GOOD, **{'X-Powered-By': 'PHP/8.1', 'Server': 'nginx/1.25.3'})
    hdrs = {x['header'] for x in analyze_security_headers(h)}
    assert 'x-powered-by' in hdrs
    assert 'server' in hdrs


def test_server_without_version_not_flagged():
    h = dict(_GOOD, **{'Server': 'cloudflare'})
    assert not any(x['header'] == 'server' for x in analyze_security_headers(h))


def test_severities_are_bounded():
    # hardening passivo: mai CRITICAL/HIGH
    for f in analyze_security_headers(_BARE):
        assert f['severity'] in ('medium', 'low', 'info')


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
