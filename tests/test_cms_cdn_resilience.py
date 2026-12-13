"""
Issue #87 — CMS fingerprint survives CDN cache stripping (WP/WC on
Cloudflare) + multi-CMS stack output.

Pre-fix on www.prontoimprese.it (WP + WooCommerce behind Cloudflare):
    - cookies stripped (-25), x-pingback stripped (-25) → only body(+35)
      + behavioural path(+15) = 50 exactly — passed, but MEDIUM
    - Actually the live scan reported "No CMS detected"
    - WP and WC collapsed into a single `best`

Fix layers:
1. Cache-stable body equivalents: rel="https://api.w.org/", <link
   rel="pingback", /wp-json/ grant the +25 header weight when the real
   header is missing (CDN-stripped). Awarded in the "no header matched"
   fallback.
2. Adaptive threshold: 50 → 45 when a CDN layer is present in the
   reconstructed stack.
3. Multi-CMS output: emit every CMS above threshold (cap 3), not just
   the best.
4. Diagnostic log when no CMS fired: top-3 scored candidates with
   score and evidence-count so operators can see WHY.

Source-anchored tests + a behavioural smoke test for multi-CMS.
"""

import inspect
from unittest.mock import MagicMock

from core.traceroute.application_traceroute_v4 import ProgressiveStackAnalyzer


# ---------- source anchors ------------------------------------------- #

def test_cache_stable_equivalents_dict_defined():
    """Class-level dict that maps CMS → body patterns equivalent to the
    stripped header."""
    src = inspect.getsource(ProgressiveStackAnalyzer)
    assert '_CMS_CACHE_STABLE_HEADER_EQUIVALENTS' in src
    # Known WP cache-stable markers
    assert 'rel="https://api.w.org/"' in src
    assert '<link rel="pingback"' in src
    assert '/wp-json/' in src


def test_woocommerce_has_cache_stable_markers():
    """WC lives with WP and inherits the same CDN problem."""
    assert 'wc_ajax_url' in \
        ProgressiveStackAnalyzer._CMS_CACHE_STABLE_HEADER_EQUIVALENTS['woocommerce']


def test_cms_fingerprinting_lowers_threshold_behind_cdn():
    src = inspect.getsource(ProgressiveStackAnalyzer.deep_cms_fingerprinting)
    # `behind_cdn` computed from the stack; adaptive threshold
    assert 'behind_cdn' in src
    assert 'cms_threshold = 45 if behind_cdn else 50' in src


def test_cms_fingerprinting_uses_body_equivalents_only_when_header_missed():
    """The equivalents compensate for a MISSING header, not add on top.
    So the body-equivalent check must sit inside the `if not matched_header`
    branch, not fire unconditionally."""
    src = inspect.getsource(ProgressiveStackAnalyzer.deep_cms_fingerprinting)
    # The equivalent lookup follows the `if not matched_header` guard
    idx_guard = src.index('if not matched_header:')
    idx_eq = src.index('_CMS_CACHE_STABLE_HEADER_EQUIVALENTS')
    assert idx_eq > idx_guard, \
        "body-equivalent lookup not gated by `if not matched_header`"


def test_multi_cms_output_present():
    """Every CMS above threshold must be emitted, capped at 3."""
    src = inspect.getsource(ProgressiveStackAnalyzer.deep_cms_fingerprinting)
    assert 'for match in detected[:3]:' in src, \
        "multi-CMS emission loop not present"


def test_diagnostic_log_when_no_cms_fired():
    """The 'No CMS detected' log must include the top scored candidates
    so the operator understands WHY it didn't pass."""
    src = inspect.getsource(ProgressiveStackAnalyzer.deep_cms_fingerprinting)
    assert 'all_scored' in src
    assert 'top: {breakdown}' in src


# ---------- end-to-end smoke test ----------------------------------- #

class _FakeResp:
    def __init__(self, text='', headers=None, cookies=None):
        self.text = text
        self.headers = headers or {}
        from http.cookies import SimpleCookie
        c = SimpleCookie()
        for k in cookies or []:
            c[k] = 'x'
        # Minimal interface: `.keys()` is what the loop uses
        self.cookies = type('C', (), {'keys': lambda s: list(c.keys())})()


def _analyzer_with_cdn(cdn_layer='CDN'):
    a = ProgressiveStackAnalyzer.__new__(ProgressiveStackAnalyzer)
    a.stack = {
        'layers': [{'type': cdn_layer, 'component': 'cloudflare', 'confidence': 80}],
        'timeline': [], 'confidence': {}, 'correlations': [],
    }
    a._deep_rejected_types = set()
    a.target_url = 'http://t.example'
    a.session = MagicMock()
    a.session.get.return_value = MagicMock(status_code=404)  # no behavioural match
    a.rate_limiter = MagicMock()
    a.fingerprints = {
        'cms_detection': {
            'wordpress': {
                'body_patterns': ['wp-content'],
                'cookies': ['wordpress_logged_in'],
                'headers': ['x-pingback'],
                'tech_headers': {},
                'behavioral_paths': ['/wp-login.php'],
            },
            'woocommerce': {
                'body_patterns': ['woocommerce'],
                'cookies': ['woocommerce_cart_hash'],
                'headers': ['x-wc-session'],
                'tech_headers': {},
                'behavioral_paths': ['/?wc-ajax=get_refreshed_fragments'],
            },
        }
    }
    a.log = lambda *a, **k: None   # silence log
    return a


def test_wp_wc_both_detected_behind_cdn_via_body_equivalents():
    """The regression scenario: body shows wp-content + rel=api.w.org +
    woocommerce + wc_ajax_url; cookies and x-pingback are stripped by
    Cloudflare cache. Both CMSes should be detected, not collapsed."""
    a = _analyzer_with_cdn()

    body = ('<html><head><link rel="pingback" href="/xmlrpc.php"/>'
            '<link rel="https://api.w.org/" href="/wp-json/"/>'
            '</head><body>'
            '<link href="/wp-content/themes/foo.css"/>'
            '<script>var wc_ajax_url = "/?wc-ajax=%%endpoint%%";</script>'
            '<div class="woocommerce">...</div>'
            '</body></html>').lower()
    resp = _FakeResp(
        text=body,
        headers={'Server': 'cloudflare', 'cf-cache-status': 'HIT'},
        cookies=[],
    )
    a.deep_cms_fingerprinting(resp)
    cms_layers = [l for l in a.stack['layers'] if l['type'] == 'CMS']
    names = sorted(l['component'] for l in cms_layers)
    assert names == ['woocommerce', 'wordpress'], \
        f"expected both CMSes detected via body equivalents, got {names}"
