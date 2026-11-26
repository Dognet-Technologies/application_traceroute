"""
Characterization (golden) tests for stack detection — Phase 0 of the
stack-detection rework (docs/STACK-DETECTION-PLAN.md).

These freeze the CURRENT behaviour of the pure, deterministic detection methods
(analyze_header_timeline + _identify_* helpers) so the Phase 1 refactor
(exact-match header registry) changes it visibly and on purpose. The current
output includes well-known FALSE POSITIVES from substring matching — they are
asserted here so the fix flips them intentionally, not silently.

Fixtures are built from real response shapes seen in results/*/debug_*.json.
"""

import requests
from requests.structures import CaseInsensitiveDict

from core.traceroute.application_traceroute_v4 import (
    ProgressiveStackAnalyzer,
    _normalize_target_url,
)


def make_response(status, headers, body=''):
    """Build a requests.Response with the given headers/status/body (no network)."""
    r = requests.models.Response()
    r.status_code = status
    r.headers = CaseInsensitiveDict(headers)
    r._content = body.encode()
    return r


# A realistic Cloudflare + nginx + PHP response with a Via chain (varnish, google).
CLOUDFLARE_NGINX = {
    'Server': 'nginx',
    'CF-Ray': '7a1b2c3d4e5f6789-FRA',
    'CF-Cache-Status': 'HIT',
    'X-Powered-By': 'PHP/7.4.3',
    'Via': '1.1 varnish, 1.1 google',
}


def _timeline_pairs(headers, status=200, body='<html>hello</html>'):
    analyzer = ProgressiveStackAnalyzer('https://example.com')
    timeline = analyzer.analyze_header_timeline(make_response(status, headers, body))
    return {(e.get('type'), e.get('component')) for e in timeline}


def test_cloudflare_nginx_timeline_no_cross_vendor_false_positives():
    # After F1 (exact header-name match + generic-header guard): the cross-vendor
    # false positives keyed off generic headers (X-Powered-By, etc.) are gone.
    pairs = _timeline_pairs(CLOUDFLARE_NGINX)
    vendors = {c for (_t, c) in pairs}

    # Correct detections survive:
    assert ('cdn', 'cloudflare') in pairs
    assert ('framework', 'php') in pairs
    assert ('backend', 'nginx') in pairs or ('backend', 'nginx_web_server') in pairs

    # Cross-vendor FALSE POSITIVES removed by F1:
    assert 'mysql_mariadb' not in vendors        # was via tech_headers X-Powered-By:php
    assert 'nodejs_express' not in vendors        # was via headers:['x-powered-by']

    # NOTE: the same-vendor Cloudflare split (waf/cache/workers) still remains here
    # and is addressed by the dedup/vendor-family step (F8-F10), not F1.


def test_characterize_identify_from_server():
    # Current behavior of Server-header identification.
    a = ProgressiveStackAnalyzer('https://example.com')
    assert a._identify_from_value('Server', 'nginx') == 'nginx_web_server'
    assert a._identify_from_value('Server', 'Apache/2.4.41 (Ubuntu)') == 'apache_httpd/2.4.41'
    assert a._identify_from_value('Server', 'Microsoft-IIS/10.0') == 'ms_iis/10.0'
    # Known FALSE POSITIVE today: Server:cloudflare maps to 'cloudflare_workers'
    # (serverless), which has nothing to do with the origin server. Phase 1 fixes it.
    assert a._identify_from_value('Server', 'cloudflare') == 'cloudflare_workers'


class _BenignSession:
    def get(self, *args, **kwargs):
        return make_response(200, {}, 'ok')


class _NoRateLimiter:
    def wait(self):
        pass


def test_deep_waf_detects_via_value_style_header():
    # Final-review regression: WAF 'headers' signatures include VALUE-style entries
    # (server: safedog, armor, yunjiasu-nginx, ...), so matching must be against
    # "name: value", not exact header name.
    a = ProgressiveStackAnalyzer('https://t.example')
    a.session = _BenignSession()
    a.stack['layers'] = []
    baseline = make_response(403, {'Server': 'safedog'}, 'blocked')
    a.deep_waf_fingerprinting(baseline)
    waf = {l['component'] for l in a.stack['layers'] if l['type'] == 'WAF'}
    assert 'safedog' in waf, f"value-style WAF header not detected; got {waf}"


def test_deep_database_no_inference_only_detection():
    # F5: X-Powered-By:php (tech header) + php backend correlation are both
    # inferential; without a DIRECT DB signal they must NOT create a DATABASE layer.
    a = ProgressiveStackAnalyzer('https://t.example')
    a.session = _BenignSession()
    a.rate_limiter = _NoRateLimiter()
    a.stack['layers'] = [{'type': 'FRAMEWORK', 'component': 'php'}]
    baseline = make_response(200, {'X-Powered-By': 'PHP/8.1'}, '<html>ok</html>')
    a.deep_database_fingerprinting(baseline)
    db = [l['component'] for l in a.stack['layers'] if l['type'] == 'DATABASE']
    assert db == [], f"inference-only DB detection (F5): {db}"


def test_deep_database_detects_on_direct_error_signal():
    # A real DB error in the body is a direct signal → detection is allowed.
    a = ProgressiveStackAnalyzer('https://t.example')
    a.session = _BenignSession()
    a.rate_limiter = _NoRateLimiter()
    a.stack['layers'] = []
    baseline = make_response(
        200, {}, "Warning: you have an error in your SQL syntax; check the MySQL server manual")
    a.deep_database_fingerprinting(baseline)
    db = [l['component'] for l in a.stack['layers'] if l['type'] == 'DATABASE']
    assert 'mysql_mariadb' in db, f"direct DB error not detected; got {db}"


class _FakeBlockingSession:
    """Session stub: every request returns a WAF 'block' (403 + Incapsula body)."""
    def get(self, *args, **kwargs):
        return make_response(403, {}, 'Incapsula incident ID 123 - access denied')


def test_deep_waf_detects_via_body_and_active_schema():
    # F2: deep_waf previously read keys (block_patterns, response_signatures) that
    # the WAF DB does not define, so body/cookie/code detection was dead. It now
    # reads the real schema (body_patterns, response_codes), so a WAF revealed only
    # in the body + an active 403 block is detected.
    a = ProgressiveStackAnalyzer('https://t.example')
    a.session = _FakeBlockingSession()
    a.stack['layers'] = []
    baseline = make_response(403, {}, 'Request blocked by Incapsula / Imperva')
    a.deep_waf_fingerprinting(baseline)
    waf = [l for l in a.stack['layers'] if l['type'] == 'WAF']
    assert any(l['component'] == 'imperva' for l in waf), f"imperva not detected via body/active; got {waf}"


def test_normalize_target_url():
    # A: a single-slash scheme (the real 'https:/www.sony.com' crash) is fixed,
    # a missing scheme is added, and a hostless URL is rejected cleanly.
    assert _normalize_target_url('https:/www.sony.com') == 'https://www.sony.com'
    assert _normalize_target_url('https:example.com') == 'https://example.com'
    assert _normalize_target_url('http:/example.com') == 'http://example.com'
    assert _normalize_target_url('www.example.com') == 'https://www.example.com'
    assert _normalize_target_url('https://example.com/p') == 'https://example.com/p'
    assert _normalize_target_url('  https://example.com  ') == 'https://example.com'
    for bad in ('https://', 'http:///x', ''):
        try:
            _normalize_target_url(bad)
            assert False, f"expected ValueError for {bad!r}"
        except ValueError:
            pass


def test_deep_cdn_measures_latency_once_and_records_only_winner():
    # F14: latency is measured once (not per candidate) and recorded only for the
    # detected CDN, so the scanner's RTT no longer poisons every vendor's prior.
    a = ProgressiveStackAnalyzer('https://t.example')
    a.session = _BenignSession()
    a.rate_limiter = _NoRateLimiter()

    timing_calls = []

    class _DB:
        def get_prior(self, key, static_fallback):
            return static_fallback

        def record_timing(self, scan_id, target, cdn, tool, latency):
            timing_calls.append(cdn)

    a.learning_db = _DB()
    a.scan_id = 1

    measured = {'n': 0}

    def fake_measure():
        measured['n'] += 1
        return 30.0

    a._measure_latency = fake_measure
    a.stack['layers'] = []
    a.deep_cdn_fingerprinting(make_response(200, {'CF-Ray': 'abc'}, 'cloudflare detected'))

    assert measured['n'] == 1, f"_measure_latency called {measured['n']}x, want 1 (F14)"
    assert len(timing_calls) <= 1, f"record_timing called {len(timing_calls)}x, want <=1 (F14)"
    if timing_calls:
        assert timing_calls[0] == 'cloudflare'


def test_header_value_is_not_turned_into_a_component():
    # F7: X-Cache: HIT / X-Runtime: 0.0123 must not create components named 'hit'
    # or '0.0123'; the header NAME maps to a role/vendor instead.
    pairs = _timeline_pairs({'X-Cache': 'HIT', 'X-Runtime': '0.0123'})
    comps = {c for (_t, c) in pairs}
    assert 'hit' not in comps, f"value became a component (F7): {comps}"
    assert '0.0123' not in comps
    assert ('cache', 'generic_cache') in pairs


def test_cloudflare_edge_header_does_not_imply_workers():
    # F1/F8: cf-ray identifies the Cloudflare edge, not Workers. A plain Cloudflare
    # site must not be reported as serverless cloudflare_workers.
    pairs = _timeline_pairs(CLOUDFLARE_NGINX)
    assert ('serverless', 'cloudflare_workers') not in pairs
    assert all(c != 'cloudflare_workers' for (_t, c) in pairs)


def test_deduplicate_layers_merges_evidence():
    # F9: deduping two records of the same (type, family) keeps the highest
    # confidence AND the union of their evidence, instead of dropping one.
    a = ProgressiveStackAnalyzer('https://t.example')
    a.stack['layers'] = [
        {'type': 'CDN', 'component': 'cloudflare', 'confidence': 40,
         'evidence': ['Header: cf-ray']},
        {'type': 'CDN', 'component': 'cloudflare', 'confidence': 60,
         'evidence': ['Body: cloudflare']},
    ]
    a._deduplicate_layers()
    cdn = [l for l in a.stack['layers'] if l['type'] == 'CDN']
    assert len(cdn) == 1
    assert cdn[0]['confidence'] == 60
    assert 'Header: cf-ray' in cdn[0]['evidence']
    assert 'Body: cloudflare' in cdn[0]['evidence']


def test_resolve_vendor_conflicts_keeps_layered_waf():
    # F10: a non-Cloudflare WAF behind Cloudflare (layered defence) must survive.
    a = ProgressiveStackAnalyzer('https://t.example')
    a.stack['layers'] = [
        {'type': 'CDN', 'component': 'cloudflare', 'confidence': 90},
        {'type': 'WAF', 'component': 'modsecurity', 'confidence': 55},
        {'type': 'WAF', 'component': 'cloudflare_waf', 'confidence': 50},
    ]
    a._resolve_vendor_conflicts()
    waf = {l['component'] for l in a.stack['layers'] if l['type'] == 'WAF'}
    assert 'modsecurity' in waf, f"layered WAF erased (F10): {waf}"
    assert 'cloudflare_waf' in waf


def test_generic_header_alone_does_not_identify_vendor():
    # A bare X-Powered-By / X-Request-ID must not create vendor layers (F1).
    pairs = _timeline_pairs({'X-Powered-By': 'PHP/8.1', 'X-Request-ID': 'abc123'})
    vendors = {c for (_t, c) in pairs}
    assert 'nodejs_express' not in vendors
    assert 'mysql_mariadb' not in vendors
    assert 'rails' not in vendors
    # X-Powered-By value still identifies the framework via the discovery map:
    assert ('framework', 'php') in pairs


_TESTS = [
    test_cloudflare_nginx_timeline_no_cross_vendor_false_positives,
    test_characterize_identify_from_server,
    test_deep_waf_detects_via_body_and_active_schema,
    test_deep_waf_detects_via_value_style_header,
    test_deep_database_no_inference_only_detection,
    test_deep_database_detects_on_direct_error_signal,
    test_normalize_target_url,
    test_deep_cdn_measures_latency_once_and_records_only_winner,
    test_header_value_is_not_turned_into_a_component,
    test_cloudflare_edge_header_does_not_imply_workers,
    test_deduplicate_layers_merges_evidence,
    test_resolve_vendor_conflicts_keeps_layered_waf,
    test_generic_header_alone_does_not_identify_vendor,
]


if __name__ == '__main__':
    import sys
    failed = 0
    for t in _TESTS:
        try:
            t()
            print(f"PASS  {t.__name__}")
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print(f"FAIL  {t.__name__}: {exc}")
    print(f"\n{len(_TESTS) - failed}/{len(_TESTS)} passed")
    sys.exit(1 if failed else 0)
