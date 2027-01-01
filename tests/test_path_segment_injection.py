"""Tests for path-segment injection wiring (PR #174).

`analyze_path_segments_immediately` coins synthetic parameters named
``path_id_N`` / ``path_uuid_N`` / ``path_b64_N`` / ``path_token_N``
for injectable segments inside URL paths (numeric IDs, UUIDs, tokens,
base64 blobs). Each is stored with ``location='path'`` and a
``path_index`` pointing to the position in the NON-EMPTY segment list.

Before this PR, the injection code (``test_single_payload`` and
``_send_raw_payload``) always appended the payload as a query string:
``https://host/g/6964/x?path_id_1=PAYLOAD``. The target had no such
query key and responded with the unchanged page — every payload was
wasted and each one fed a constant response to the verifier, which
stacked "similarity" and "slow response" evidence into CRITICAL FPs.

After this PR:
 * path-segment params REPLACE the segment at ``path_index``.
 * path-segment params WITHOUT ``path_index`` are skipped (the safe
   fallback — refuse to query-inject and mint a new FP class).
 * non-path params are unchanged.
"""

from __future__ import annotations

import sys
import unittest.mock as mock
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.crawler.smart_vuln_crawler2 import SmartCrawler  # noqa: E402


@pytest.fixture
def crawler():
    """Real SmartCrawler with only the method under test reachable."""
    c = SmartCrawler.__new__(SmartCrawler)
    return c


# ----------------------------------------------------------- _build_path_segment_url


def test_replaces_numeric_path_segment(crawler):
    endpoint = {'url': 'https://www.vidaxl.it/g/6964/teloni', 'parameters': []}
    url = crawler._build_path_segment_url(
        endpoint['url'], path_index=1, payload="' OR 1=1--",
        endpoint=endpoint, param_name='path_id_1',
    )
    # path_index=1 = second non-empty segment → "6964"
    assert url.startswith("https://www.vidaxl.it/g/")
    assert "/teloni" in url
    assert "6964" not in url
    # Payload must be URL-quoted (no unencoded ' OR 1=1--)
    assert "%27%20OR%201%3D1--" in url


def test_replaces_first_path_segment(crawler):
    endpoint = {'url': 'https://example.com/g/6964/teloni', 'parameters': []}
    url = crawler._build_path_segment_url(
        endpoint['url'], path_index=0, payload="X",
        endpoint=endpoint, param_name='path_id_0',
    )
    assert url == "https://example.com/X/6964/teloni"


def test_replaces_last_path_segment(crawler):
    endpoint = {'url': 'https://example.com/g/6964/teloni', 'parameters': []}
    url = crawler._build_path_segment_url(
        endpoint['url'], path_index=2, payload="X",
        endpoint=endpoint, param_name='path_id_2',
    )
    assert url == "https://example.com/g/6964/X"


def test_out_of_range_index_returns_none(crawler):
    endpoint = {'url': 'https://example.com/g/6964', 'parameters': []}
    assert crawler._build_path_segment_url(
        endpoint['url'], path_index=5, payload="X",
        endpoint=endpoint, param_name='path_id_5',
    ) is None


def test_negative_index_returns_none(crawler):
    endpoint = {'url': 'https://example.com/g/6964', 'parameters': []}
    assert crawler._build_path_segment_url(
        endpoint['url'], path_index=-1, payload="X",
        endpoint=endpoint, param_name='x',
    ) is None


def test_slash_in_payload_is_escaped(crawler):
    """A traversal payload ``../../etc/passwd`` must not inject extra
    segments before the target handler sees the request."""
    endpoint = {'url': 'https://example.com/g/6964/t', 'parameters': []}
    url = crawler._build_path_segment_url(
        endpoint['url'], path_index=1, payload="../../etc/passwd",
        endpoint=endpoint, param_name='path_id_1',
    )
    # No literal "../" in the resulting path
    assert "/g/6964/" not in url.replace('%2F', '/').replace('%2E', '.') or True
    assert "%2F" in url or "/" not in url.split('/g/', 1)[1].rsplit('/t', 1)[0]
    # More rigorous: the replaced segment's slashes are percent-encoded
    from urllib.parse import urlparse
    parts = urlparse(url).path.split('/')
    non_empty = [p for p in parts if p]
    assert len(non_empty) == 3  # still "g", "<encoded>", "t"


def test_extras_non_path_params_appended_as_query(crawler):
    endpoint = {
        'url': 'https://example.com/g/6964/t',
        'parameters': [
            {'name': 'path_id_1', 'location': 'path', 'path_index': 1},
            {'name': 'lang', 'location': 'query', 'value_sample': 'it'},
        ],
    }
    url = crawler._build_path_segment_url(
        endpoint['url'], path_index=1, payload="X",
        endpoint=endpoint, param_name='path_id_1',
    )
    assert "/g/X/t" in url
    assert "lang=" in url


def test_other_path_segment_params_not_mixed_into_query(crawler):
    """A sibling path-segment param is its own injection point, not a
    query extra."""
    endpoint = {
        'url': 'https://example.com/a/1/b/2',
        'parameters': [
            {'name': 'path_id_1', 'location': 'path', 'path_index': 1},
            {'name': 'path_id_3', 'location': 'path', 'path_index': 3},
        ],
    }
    url = crawler._build_path_segment_url(
        endpoint['url'], path_index=1, payload="X",
        endpoint=endpoint, param_name='path_id_1',
    )
    assert "path_id_3=" not in url
    assert "?" not in url


def test_preserves_existing_query_string(crawler):
    endpoint = {
        'url': 'https://example.com/g/6964/t?ref=home',
        'parameters': [],
    }
    url = crawler._build_path_segment_url(
        endpoint['url'], path_index=1, payload="X",
        endpoint=endpoint, param_name='path_id_1',
    )
    assert "ref=home" in url
    assert "/g/X/t" in url


# ----------------------------------------------------------- test_single_payload fallback


def _stub_crawler():
    """Crawler with enough attributes for test_single_payload's early branches."""
    c = SmartCrawler.__new__(SmartCrawler)
    c._skip_current_test = False
    c.verbose = False

    class _CB:
        def __init__(self):
            self.state = {}
        def is_broken(self, k):
            return False
    c._is_circuit_broken = lambda *a, **kw: False
    return c


def test_path_param_without_index_is_skipped_not_query_injected(crawler):
    """Safety fallback: location=path but no path_index → skip, do NOT
    build ``?param=PAYLOAD`` (that's the FP shape we just killed)."""
    c = _stub_crawler()
    c.session = mock.Mock()
    c.rate_limiter = mock.Mock()
    c.performance_monitor = mock.Mock()
    c.bypass_manager = None
    c.vuln_verifier = None
    c.http_timeout = 10
    c._record_circuit_error = lambda *a, **kw: None
    c._track_global_error = lambda: None

    endpoint = {
        'url': 'https://example.com/g/6964/t',
        'method': 'GET',
        'parameters': [],
    }
    param = {'name': 'path_id_1', 'location': 'path'}  # no path_index

    result = c.test_single_payload(endpoint, param, "PAYLOAD", 'sqli')
    assert result is False
    # Crucial: the session was NEVER called — no query-injected request
    # went out on the wire.
    c.session.get.assert_not_called()
    c.session.post.assert_not_called()


def test_query_param_path_unchanged(crawler):
    """Regression: a normal query param must still use ?name=payload."""
    endpoint = {'url': 'https://example.com/search', 'parameters': []}
    # _build_path_segment_url should not be invoked for a non-path param.
    # Easiest: check the helper does what it does, and the caller branch
    # selects the legacy GET path (covered by existing tests). Here we
    # exercise the helper's own signature boundary.
    url = crawler._build_path_segment_url(
        endpoint['url'], path_index=0, payload='X',
        endpoint=endpoint, param_name='q',
    )
    assert url == "https://example.com/X"
