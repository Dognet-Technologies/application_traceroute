"""Origin-IP discovery (bypass CDN-WAF). Seam resolver/http_get → niente rete."""

from core.fusion.origin_discovery import discover_origin, is_cdn_waf

_BASELINE = ("<html><head><title>ACME Shop - Home</title></head><body>"
             "Welcome to the ACME online store. Browse our catalogue of widgets, "
             "gadgets and gizmos. Sign in to your account.</body></html>")


def test_is_cdn_waf():
    assert is_cdn_waf('cloudflare_waf')
    assert is_cdn_waf('imperva_incapsula')
    assert is_cdn_waf('akamai')
    assert is_cdn_waf('sucuri')
    assert not is_cdn_waf('modsecurity')
    assert not is_cdn_waf('f5_asm')
    assert not is_cdn_waf(None)


def _resolver_with(origin_sub, origin_ip):
    def r(h):
        if h in ('t.com', 'www.t.com'):
            return ['104.16.1.1']               # IP di fronting Cloudflare
        if h == f'{origin_sub}.t.com':
            return [origin_ip]
        return []
    return r


def test_finds_direct_origin_by_title_match():
    http = lambda ip, host: ({'status': 200, 'text': _BASELINE} if ip == '8.8.8.8' else None)
    res = discover_origin("https://t.com", baseline_text=_BASELINE,
                          resolver=_resolver_with('origin', '8.8.8.8'),
                          http_get=http, cdn_ranges=['104.16.0.0/13'])
    assert res['origin'] and res['origin']['ip'] == '8.8.8.8'
    assert res['origin']['via'] == 'origin.t.com'


def test_excludes_candidate_in_cdn_range():
    res = discover_origin("https://t.com", baseline_text=_BASELINE,
                          resolver=_resolver_with('origin', '104.16.9.9'),  # ancora Cloudflare
                          http_get=lambda ip, h: {'status': 200, 'text': _BASELINE},
                          cdn_ranges=['104.16.0.0/13'])
    assert res['candidates'] == []
    assert res['origin'] is None


def test_candidate_found_but_not_confirmed_when_content_differs():
    # IP candidato valido ma serve un sito DIVERSO → anti-FP: non è l'origine
    other = "<html><title>nginx default</title>It works! placeholder page.</html>"
    res = discover_origin("https://t.com", baseline_text=_BASELINE,
                          resolver=_resolver_with('dev', '9.9.9.9'),
                          http_get=lambda ip, h: {'status': 200, 'text': other},
                          cdn_ranges=['104.16.0.0/13'])
    assert '9.9.9.9' in res['candidates']
    assert res['origin'] is None


def test_not_confirmed_on_waf_block_response():
    res = discover_origin("https://t.com", baseline_text=_BASELINE,
                          resolver=_resolver_with('origin', '9.9.9.9'),
                          http_get=lambda ip, h: {'status': 403, 'text': 'Attention Required! Cloudflare'},
                          cdn_ranges=['104.16.0.0/13'])
    assert res['origin'] is None            # 403 WAF block → non è un bypass


def test_no_candidates_when_only_fronted():
    def r(h):
        return ['104.16.1.1'] if h in ('t.com', 'www.t.com') else []
    res = discover_origin("https://t.com", baseline_text=_BASELINE, resolver=r,
                          http_get=lambda ip, h: None, cdn_ranges=['104.16.0.0/13'])
    assert res['candidates'] == [] and res['origin'] is None


def test_excludes_private_internal_candidate_ips():
    # un sottodominio che risolve a IP privato/interno NON è un'origine pubblica
    for internal in ('10.0.0.5', '127.0.0.1', '169.254.169.254', '192.168.1.1'):
        res = discover_origin("https://t.com", baseline_text=_BASELINE,
                              resolver=_resolver_with('dev', internal),
                              http_get=lambda ip, h: {'status': 200, 'text': _BASELINE},
                              cdn_ranges=['104.16.0.0/13'])
        assert res['candidates'] == [], f"{internal} non doveva essere candidato"
        assert res['origin'] is None


def test_graceful_on_no_host():
    res = discover_origin("not a url", baseline_text=_BASELINE,
                          resolver=lambda h: [], http_get=lambda ip, h: None)
    assert res['origin'] is None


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
