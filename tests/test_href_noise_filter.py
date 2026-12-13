"""
Issue #72 — HTML <a>/<link> href extraction must drop malformed noise.

Pre-fix: JS auto-discovery already had ``_plausible_api_path`` (commit
ef97497) to drop candidates like ``/api/"https://twitter.com/x"`` that
poisoned the crawl with 500 responses at scale. The same noise appears
in HTML extraction (href="..."); fix brings parity by filtering before
``_queue_url``.

Design nuance: ``_plausible_api_path`` is TOO AGGRESSIVE for HTML — it
also rejects valid external links (``.com``, ``://``). For HTML we only
want to drop OBVIOUSLY MALFORMED hrefs (embedded URL in quotes, control
chars, > 1 scheme marker). A new method ``_looks_like_malformed_href``
captures exactly that.
"""

from core.crawler.smart_vuln_crawler2 import SmartCrawler


def _crawler():
    c = SmartCrawler.__new__(SmartCrawler)
    return c


# ---------- Malformed hrefs: DROPPED ---------- #

def test_embedded_url_in_quotes_is_dropped():
    """The exact IKEA / Juice Shop noise pattern."""
    c = _crawler()
    assert c._looks_like_malformed_href('/api/"https://twitter.com/x"') is True
    assert c._looks_like_malformed_href("/path/'https://evil'") is True


def test_angle_brackets_in_href_dropped():
    c = _crawler()
    assert c._looks_like_malformed_href('/path/<script>') is True


def test_backslash_in_href_dropped():
    c = _crawler()
    assert c._looks_like_malformed_href('/api/\\x22evil') is True


def test_space_in_href_dropped():
    c = _crawler()
    assert c._looks_like_malformed_href('/api/foo bar') is True


def test_encoded_quote_sequences_dropped():
    c = _crawler()
    assert c._looks_like_malformed_href('/api/%22evil%22') is True
    assert c._looks_like_malformed_href('/api/%5cx') is True


def test_double_scheme_dropped():
    """A /api/<URL> containing a nested scheme:// is template-broken."""
    c = _crawler()
    assert c._looks_like_malformed_href('/api/http://evil.com/x') is True
    assert c._looks_like_malformed_href(
        'https://good.com/api/https://evil.com'
    ) is True


def test_very_long_href_dropped():
    c = _crawler()
    assert c._looks_like_malformed_href('/x' + 'a' * 1500) is True


# ---------- Valid hrefs: KEPT ---------- #

def test_normal_relative_href_kept():
    c = _crawler()
    assert c._looks_like_malformed_href('/about') is False
    assert c._looks_like_malformed_href('/user/profile') is False
    assert c._looks_like_malformed_href('/api/v1/users') is False


def test_normal_absolute_https_href_kept():
    """External .com link is a legitimate anchor target — must NOT be
    dropped like _plausible_api_path would do."""
    c = _crawler()
    assert c._looks_like_malformed_href('https://example.com/path') is False
    assert c._looks_like_malformed_href('http://docs.example.org/x') is False


def test_relative_href_with_query_kept():
    c = _crawler()
    assert c._looks_like_malformed_href('/search?q=hello') is False
    assert c._looks_like_malformed_href('/api/users?id=5') is False


def test_fragment_href_kept():
    c = _crawler()
    assert c._looks_like_malformed_href('/page#section') is False
    assert c._looks_like_malformed_href('#top') is False
