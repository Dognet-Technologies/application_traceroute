"""Smoke tests for the Magento 2 fingerprint signatures.

The vidaxl.it live scan showed Cloudflare stripping every Magento header
and cookie, so the previous Magento-1-era body_patterns scored 0 and the
CMS fingerprint reported "no detection" on an obvious Magento 2 target.
These tests pin the Magento 2 signatures that must survive CDN caching.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.traceroute.application_traceroute_v4 import (  # noqa: E402
    ProgressiveStackAnalyzer,
)


def _magento_fp():
    """Return the raw magento fingerprint dict as defined on the analyzer."""
    analyzer = ProgressiveStackAnalyzer('https://example.com')
    return analyzer.fingerprints['cms_detection']['magento']


def test_magento_body_patterns_cover_m2_static_pipeline():
    body_patterns = set(_magento_fp()['body_patterns'])
    # M2-specific markers that would NOT appear on M1
    assert '/pub/static/' in body_patterns
    assert '/static/version' in body_patterns
    assert 'requirejs-config.js' in body_patterns
    assert 'Magento_Theme' in body_patterns


def test_magento_body_patterns_keep_m1_backwards_compat():
    body_patterns = set(_magento_fp()['body_patterns'])
    # M1 markers must still be there — we want this signature to catch BOTH.
    assert 'mage/' in body_patterns
    assert '/skin/frontend/' in body_patterns
    assert 'Mage.Cookies' in body_patterns


def test_magento_cookies_cover_m2_session_pipeline():
    cookies = set(_magento_fp()['cookies'])
    assert 'mage-cache-storage' in cookies
    assert 'mage-cache-sessid' in cookies
    assert 'form_key' in cookies


def test_magento_behavioral_paths_include_m2_customer_routes():
    paths = set(_magento_fp()['behavioral_paths'])
    assert '/customer/account/login' in paths
    assert '/checkout/cart' in paths


def test_magento_cache_stable_body_equivalents_are_registered():
    """When the CDN strips Magento headers, these body strings must stand in
    for the x-magento-* header match (25 pts) via the _CMS_CACHE_STABLE_
    HEADER_EQUIVALENTS mechanism (Issue #87)."""
    from core.traceroute.application_traceroute_v4 import (
        ProgressiveStackAnalyzer as PSA,
    )
    eqs = PSA._CMS_CACHE_STABLE_HEADER_EQUIVALENTS.get('magento', [])
    assert any('/pub/static/version' in e or 'Magento_Theme/' in e
               for e in eqs)
