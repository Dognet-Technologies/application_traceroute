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

from core.traceroute.application_traceroute_v4 import ProgressiveStackAnalyzer
from core.detection import header_signals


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


def test_characterize_cloudflare_nginx_timeline_current_behavior():
    # Snapshot of CURRENT output. The commented pairs are FALSE POSITIVES from
    # substring matching (no signal for them in the headers) — Phase 1 removes them.
    pairs = _timeline_pairs(CLOUDFLARE_NGINX)

    # Correct detections that MUST survive the refactor:
    assert ('cdn', 'cloudflare') in pairs
    assert ('backend', 'nginx') in pairs or ('backend', 'nginx_web_server') in pairs
    assert ('framework', 'php') in pairs

    # Known FALSE POSITIVES present TODAY (substring matching). Phase 1 must drop
    # these; this test is updated to assert their ABSENCE at that point.
    assert ('database', 'mysql_mariadb') in pairs       # no DB signal — FP
    assert ('serverless', 'cloudflare_workers') in pairs  # no workers signal — FP
    assert ('microservice', 'nodejs_express') in pairs    # no node signal — FP

    # Same vendor (cloudflare) is currently split across 4 layers — ambiguity.
    cloudflare_like = {c for (_t, c) in pairs if 'cloudflare' in str(c)}
    assert len(cloudflare_like) >= 3


def test_characterize_identify_from_server():
    # Current behavior of Server-header identification.
    a = ProgressiveStackAnalyzer('https://example.com')
    assert a._identify_from_value('Server', 'nginx') == 'nginx_web_server'
    assert a._identify_from_value('Server', 'Apache/2.4.41 (Ubuntu)') == 'apache_httpd/2.4.41'
    assert a._identify_from_value('Server', 'Microsoft-IIS/10.0') == 'ms_iis/10.0'
    # Known FALSE POSITIVE today: Server:cloudflare maps to 'cloudflare_workers'
    # (serverless), which has nothing to do with the origin server. Phase 1 fixes it.
    assert a._identify_from_value('Server', 'cloudflare') == 'cloudflare_workers'


def test_header_signals_exact_match_no_false_positives():
    # Phase 1: exact-match registry on the same Cloudflare+nginx+PHP response must
    # detect the REAL components and NONE of the substring false positives.
    dets = header_signals.detect_from_headers(CLOUDFLARE_NGINX)
    pairs = {(d.layer, d.vendor) for d in dets}

    # Real components present:
    assert ('cdn', 'cloudflare') in pairs
    assert ('cache', 'cloudflare') in pairs
    assert ('backend', 'nginx') in pairs
    assert ('framework', 'php') in pairs
    assert ('cache', 'varnish') in pairs or ('proxy', 'varnish') in pairs

    # No false positives from substring matching:
    vendors = {d.vendor for d in dets}
    assert 'mysql_mariadb' not in vendors
    assert 'cloudflare_workers' not in vendors
    assert 'nodejs_express' not in vendors


def test_header_signals_server_value_parsing():
    # Server header is value-derived; cloudflare as a Server value is a CDN,
    # never 'serverless workers' (the old bug).
    assert any(d.layer == 'backend' and d.vendor == 'nginx'
               for d in header_signals.detect_from_headers({'Server': 'nginx'}))
    assert any(d.layer == 'backend' and d.vendor == 'apache'
               for d in header_signals.detect_from_headers({'Server': 'Apache/2.4.41 (Ubuntu)'}))
    dets = header_signals.detect_from_headers({'Server': 'cloudflare'})
    assert all(d.vendor != 'cloudflare_workers' for d in dets)


def test_header_signals_unknown_headers_yield_nothing():
    assert header_signals.detect_from_headers({'X-Whatever': 'random', 'Date': 'now'}) == []


_TESTS = [
    test_characterize_cloudflare_nginx_timeline_current_behavior,
    test_characterize_identify_from_server,
    test_header_signals_exact_match_no_false_positives,
    test_header_signals_server_value_parsing,
    test_header_signals_unknown_headers_yield_nothing,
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
