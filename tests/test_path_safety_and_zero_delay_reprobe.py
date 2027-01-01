"""Path-segment safety audit + SLEEP(0) FP guard.

This file asserts two invariants added after the vidaxl scan flagged
three path_id_1 FPs:

1. **Path-segment safety**: when a param's ``location='path'``, no
   injection primitive in the crawler may append the synthetic label
   (``path_id_N`` / ``path_uuid_N`` / ``path_b64_N`` / ``path_token_N``)
   to the query string or to a POST body. The only correct shape is
   rewriting the path segment at ``path_index``. This covers:
     - ``_send_raw_payload``
     - ``test_single_payload``
     - ``_make_inject`` (XSS/SQLI/SSTI/LFI/RCE context scans)
     - ``_make_send`` (open-redirect, CRLF)
     - ``_hpp_context_scan_once`` (skipped — HPP pollutes keys, not path
       segments)

2. **Zero-delay reprobe**: a time-based SQLi finding is only kept when a
   second probe with a zero-delay twin of the payload does NOT also take
   as long. This catches the vidaxl pattern where the category-not-found
   page rendered in ~5s under load — the offline curl check showed the
   backend ignores the payload entirely.

Tests run without touching the network: the session is mocked.
"""

from __future__ import annotations

import sys
import time
import types
import unittest.mock as mock
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "security-testing-suite"))

from core.crawler.smart_vuln_crawler2 import SmartCrawler  # noqa: E402


# ---------------------------------------------------------------------------
# Tiny helpers
# ---------------------------------------------------------------------------


def _path_endpoint():
    """A GET endpoint mirroring the vidaxl shape."""
    return {
        'url': 'https://www.vidaxl.it/g/500064/moduli-sezioni-per-divano',
        'method': 'GET',
        'parameters': [{
            'name': 'path_id_1',
            'location': 'path',
            'path_index': 1,
            'type': 'numeric_id',
            'value_sample': '500064',
        }],
    }


def _path_param():
    return {
        'name': 'path_id_1',
        'location': 'path',
        'path_index': 1,
        'type': 'numeric_id',
        'value_sample': '500064',
    }


def _query_param():
    return {'name': 'id', 'location': 'query'}


def _build_crawler():
    """Build a SmartCrawler skeleton without running its real ``__init__``.

    Only the attributes each test actually touches are populated.
    """
    c = SmartCrawler.__new__(SmartCrawler)
    c.session = mock.MagicMock()
    c.http_timeout = 10
    c.rate_limiter = mock.MagicMock()
    c.rate_limiter.wait = mock.MagicMock()
    c.performance_monitor = mock.MagicMock()
    c.performance_monitor.increment_requests = mock.MagicMock()
    c.performance_monitor.increment_payloads = mock.MagicMock()
    c._broken_circuits = {}
    c.auth_manager = None
    return c


def _urls_sent(session_mock):
    """Concatenate every URL the mocked session received via GET+POST."""
    urls = []
    for call in session_mock.get.call_args_list:
        urls.append(call.args[0] if call.args else call.kwargs.get('url', ''))
    for call in session_mock.post.call_args_list:
        urls.append(call.args[0] if call.args else call.kwargs.get('url', ''))
    return urls


def _post_bodies(session_mock):
    bodies = []
    for call in session_mock.post.call_args_list:
        bodies.append(call.kwargs.get('data')
                      or call.kwargs.get('json')
                      or {})
    return bodies


# ---------------------------------------------------------------------------
# 1. Zero-delay variant construction (pure function)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("payload,expected", [
    ("1' AND SLEEP(5)-- -", "1' AND SLEEP(0)-- -"),
    ("1' AND SLEEP(10)-- -", "1' AND SLEEP(0)-- -"),
    ("SELECT pg_sleep(3)", "SELECT pg_sleep(0)"),
    ("SLEEP(5.5)", "SLEEP(0)"),
    ("WAITFOR DELAY '0:0:5'", "WAITFOR DELAY '0:0:0'"),
    ("1; WAITFOR DELAY '0:0:10'; --", "1; WAITFOR DELAY '0:0:0'; --"),
    ("benchmark(10000000, MD5(1))", "benchmark(1, MD5(1))"),
    ('"+if(benchmark(3000000,MD5(1)),NULL,NULL)', '"+if(benchmark(1,MD5(1)),NULL,NULL)'),
    ("1' OR 1=1--", None),        # no time op
    ("", None),
    (None, None),
])
def test_build_zero_delay_variant(payload, expected):
    assert SmartCrawler._build_zero_delay_variant(payload) == expected


# ---------------------------------------------------------------------------
# 2. Zero-delay reprobe guard
# ---------------------------------------------------------------------------


def test_reprobe_rejects_when_zero_delay_is_also_slow():
    """The vidaxl case: SLEEP(0) on the same endpoint ALSO takes ~5s."""
    c = _build_crawler()
    slow_resp = mock.MagicMock(status_code=200, content=b'x', url='https://t/x')

    def _slow_send(endpoint, param, payload):
        # Simulate a slow error-path response regardless of payload content.
        time.sleep(0)   # stay deterministic
        return slow_resp

    with mock.patch.object(c, '_send_raw_payload', side_effect=_slow_send), \
         mock.patch('time.time', side_effect=[100.0, 105.5]):  # 5.5s reprobe
        survived = c._time_based_sqli_survives_zero_reprobe(
            _path_endpoint(), _path_param(),
            payload="1' AND SLEEP(5)-- -",
            baseline_response_time=0.5,
        )
    assert survived is False


def test_reprobe_keeps_when_zero_delay_is_fast():
    """Real SQLi: SLEEP(0) returns at baseline speed."""
    c = _build_crawler()
    fast_resp = mock.MagicMock(status_code=200, content=b'x', url='https://t/x')

    with mock.patch.object(c, '_send_raw_payload', return_value=fast_resp), \
         mock.patch('time.time', side_effect=[100.0, 100.3]):  # 0.3s reprobe
        survived = c._time_based_sqli_survives_zero_reprobe(
            _path_endpoint(), _path_param(),
            payload="1' AND SLEEP(5)-- -",
            baseline_response_time=0.5,
        )
    assert survived is True


def test_reprobe_is_noop_when_payload_has_no_parseable_delay():
    """Boolean SQLi has no delay to zero out — preserve legacy behaviour."""
    c = _build_crawler()
    with mock.patch.object(c, '_send_raw_payload') as raw:
        survived = c._time_based_sqli_survives_zero_reprobe(
            _path_endpoint(), _path_param(),
            payload="1' OR 1=1--",
            baseline_response_time=0.5,
        )
    raw.assert_not_called()
    assert survived is True


def test_reprobe_keeps_when_network_errors():
    """Never let a transient network error drop a vuln."""
    c = _build_crawler()
    with mock.patch.object(c, '_send_raw_payload',
                           side_effect=RuntimeError("boom")):
        survived = c._time_based_sqli_survives_zero_reprobe(
            _path_endpoint(), _path_param(),
            payload="SLEEP(5)",
            baseline_response_time=0.5,
        )
    assert survived is True


def test_reprobe_keeps_when_send_returns_none():
    c = _build_crawler()
    with mock.patch.object(c, '_send_raw_payload', return_value=None):
        survived = c._time_based_sqli_survives_zero_reprobe(
            _path_endpoint(), _path_param(),
            payload="SLEEP(5)",
            baseline_response_time=0.5,
        )
    assert survived is True


def test_reprobe_threshold_uses_max_of_2x_baseline_and_baseline_plus_2():
    """Floor is ``max(baseline*2.0, baseline+2.0)`` — whichever is larger."""
    c = _build_crawler()
    resp = mock.MagicMock(status_code=200, content=b'x', url='https://t/x')

    # Baseline 0.3s → floor = max(0.6, 2.3) = 2.3s
    # Reprobe 2.0s → 2.0 < 2.3 → survives (fast enough)
    with mock.patch.object(c, '_send_raw_payload', return_value=resp), \
         mock.patch('time.time', side_effect=[100.0, 102.0]):
        assert c._time_based_sqli_survives_zero_reprobe(
            _path_endpoint(), _path_param(), "SLEEP(5)", 0.3,
        ) is True

    # Baseline 5.0s → floor = max(10.0, 7.0) = 10.0s
    # Reprobe 8.0s → 8.0 < 10.0 → survives
    with mock.patch.object(c, '_send_raw_payload', return_value=resp), \
         mock.patch('time.time', side_effect=[100.0, 108.0]):
        assert c._time_based_sqli_survives_zero_reprobe(
            _path_endpoint(), _path_param(), "SLEEP(5)", 5.0,
        ) is True


# ---------------------------------------------------------------------------
# 3. Path-safety: _make_inject must NEVER emit ?path_id_1=...
# ---------------------------------------------------------------------------


def test_make_inject_rewrites_path_segment_never_emits_label_as_query():
    c = _build_crawler()
    resp = mock.MagicMock(status_code=200, content=b'x', url='https://t/x')
    resp.text = "body"
    c.session.get = mock.MagicMock(return_value=resp)

    inject, _last = c._make_inject(_path_endpoint(), _path_param())
    inject("PAYLOAD<svg>")

    urls = _urls_sent(c.session)
    assert len(urls) == 1
    u = urls[0]
    # Must rewrite the segment — 500064 is gone and the encoded payload is in its place.
    assert "500064" not in u
    assert "PAYLOAD%3Csvg%3E" in u
    # Must NOT leak the synthetic label anywhere in the URL.
    assert "path_id_1" not in u
    # Query string must be empty (the endpoint has no other params).
    assert "?" not in u


def test_make_inject_skips_path_segment_when_method_is_post():
    c = _build_crawler()
    c.session.get = mock.MagicMock()
    c.session.post = mock.MagicMock()

    endpoint = _path_endpoint()
    endpoint['method'] = 'POST'
    inject, _ = c._make_inject(endpoint, _path_param())
    result = inject("PAYLOAD")

    assert result is None
    c.session.get.assert_not_called()
    c.session.post.assert_not_called()


def test_make_send_rewrites_path_segment():
    c = _build_crawler()
    resp = mock.MagicMock(status_code=200, content=b'x', url='https://t/x')
    c.session.get = mock.MagicMock(return_value=resp)

    send = c._make_send(_path_endpoint(), _path_param())
    send("PAYLOAD")

    urls = _urls_sent(c.session)
    assert len(urls) == 1
    assert "path_id_1" not in urls[0]
    assert "PAYLOAD" in urls[0]


def test_make_inject_query_param_unchanged_behaviour():
    """Regression guard: a plain ``?id=...`` param still works."""
    c = _build_crawler()
    resp = mock.MagicMock(status_code=200, content=b'x', url='https://t/x')
    resp.text = "body"
    c.session.get = mock.MagicMock(return_value=resp)

    endpoint = {
        'url': 'https://t/search',
        'method': 'GET',
        'parameters': [{'name': 'id', 'location': 'query'}],
    }
    inject, _ = c._make_inject(endpoint, _query_param())
    inject("x")

    urls = _urls_sent(c.session)
    assert "?id=x" in urls[0]


# ---------------------------------------------------------------------------
# 4. HPP must skip path-segment params
# ---------------------------------------------------------------------------


def test_hpp_skips_path_segment_params():
    c = _build_crawler()
    c._hpp_fingerprinted = set()
    c._is_circuit_broken = lambda *_args, **_kw: False
    c.session.get = mock.MagicMock()
    c.session.post = mock.MagicMock()

    # Must return without issuing any request.
    result = c._hpp_context_scan_once(_path_endpoint(), _path_param())

    assert result is None
    c.session.get.assert_not_called()
    c.session.post.assert_not_called()


# ---------------------------------------------------------------------------
# 5. _send_raw_payload POST branch refuses path-segment params
# ---------------------------------------------------------------------------


def test_send_raw_payload_refuses_path_segment_on_post():
    c = _build_crawler()
    c._is_circuit_broken = lambda *_a, **_kw: False
    c.session.post = mock.MagicMock()
    c.session.get = mock.MagicMock()

    endpoint = _path_endpoint()
    endpoint['method'] = 'POST'
    result = c._send_raw_payload(endpoint, _path_param(), "X")

    assert result is None
    c.session.post.assert_not_called()
    c.session.get.assert_not_called()


# ---------------------------------------------------------------------------
# 6. Literal audit: neither the synthetic label nor its legacy query shape
#    appear anywhere in a run over the vidaxl reproducer.
# ---------------------------------------------------------------------------


def test_vidaxl_reproducer_no_label_leaks_into_any_request():
    """End-to-end black-box check.

    Build the exact endpoint the vidaxl scan produced, fire every
    injection primitive at it, and assert the wire never carries
    ``path_id_1`` as a query key or body field.
    """
    c = _build_crawler()
    c._is_circuit_broken = lambda *_a, **_kw: False
    c._hpp_fingerprinted = set()
    resp = mock.MagicMock(status_code=200, content=b'x', url='https://t/x')
    resp.text = "body"
    c.session.get = mock.MagicMock(return_value=resp)
    c.session.post = mock.MagicMock(return_value=resp)

    ep, pm = _path_endpoint(), _path_param()

    # _send_raw_payload
    c._send_raw_payload(ep, pm, "PAY")
    # _make_inject
    inject, _ = c._make_inject(ep, pm)
    inject("PAY2")
    # _make_send
    send = c._make_send(ep, pm)
    send("PAY3")
    # _hpp_context_scan_once (must skip silently)
    c._hpp_context_scan_once(ep, pm)

    urls = _urls_sent(c.session)
    bodies = _post_bodies(c.session)

    for u in urls:
        assert "path_id_1=" not in u, f"synthetic label leaked in {u}"
    for b in bodies:
        if isinstance(b, dict):
            assert "path_id_1" not in b, f"synthetic label leaked in body {b}"
        elif isinstance(b, str):
            assert "path_id_1=" not in b, f"label leaked in body string {b}"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
