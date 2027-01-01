"""Tests for PR #176: HPP precedence-tier filter + RCE legacy time-bound.

Live vidaxl scan (2026-12-31, 9.8h runtime) surfaced two residual FP engines
after #170/#171/#172/#173/#175:

  1. 583 HPP findings, all with ``context=precedence-fingerprint`` and
     length=0. The HPP detector itself documents this tier as "intel, not
     exploit" (hpp_context.py:172), but the crawler emitted both tiers as
     vulnerabilities, drowning real findings in noise.

  2. 4 RCE findings ``& sleep {1,5,10,15}`` on /catalogsearch/result with
     response_length 410343-410408 (constant Magento search page). #170
     bounded the RCEVerifier at Check 4; this scan bypassed it because the
     LEGACY crawler RCE branch (``analyze_response_for_vulnerability`` at
     line 12122) still used the permissive ``response_time >= expected * 0.8``
     rule.
"""

from __future__ import annotations

import sys
import unittest.mock as mock
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.detection.hpp_context import (  # noqa: E402
    HPPFinding,
    HPPPrecedence,
    HPPTechnique,
)
from core.vulnerability_verifier import (  # noqa: E402
    HTTP_TIMEOUT_S,
    _parse_time_payload_duration,
    _time_based_confirms,
)


# ============================================================ HPP FILTER


def test_precedence_fingerprint_is_not_recorded_as_vuln():
    """The intel-only tier must NOT flow into _record_context_finding."""
    from core.crawler.smart_vuln_crawler2 import SmartCrawler

    c = SmartCrawler.__new__(SmartCrawler)
    c._hpp_fingerprinted = set()
    c._is_circuit_broken = lambda *a, **kw: False
    c.rate_limiter = mock.Mock()
    c.session = mock.Mock()
    c.http_timeout = 10
    c.normalize_url = lambda u: u
    c._record_context_finding = mock.Mock()

    finding = HPPFinding(
        technique=HPPTechnique.PRECEDENCE_FINGERPRINT,
        precedence=HPPPrecedence.BOTH,
        marker_a="hppAAA",
        marker_b="hppBBB",
        confidence=70,
        evidence="precedence: both-visible",
    )

    endpoint = {'url': 'https://example.com/search', 'method': 'GET',
                'parameters': [{'name': 'q'}]}
    param = {'name': 'q'}

    with mock.patch(
        'core.crawler.smart_vuln_crawler2.probe_and_confirm_hpp',
        return_value=finding,
    ):
        c._hpp_context_scan_once(endpoint, param)

    c._record_context_finding.assert_not_called()


def test_gateway_drift_is_recorded_as_vuln():
    """The exploit-primitive tier MUST be recorded."""
    from core.crawler.smart_vuln_crawler2 import SmartCrawler

    c = SmartCrawler.__new__(SmartCrawler)
    c._hpp_fingerprinted = set()
    c._is_circuit_broken = lambda *a, **kw: False
    c.rate_limiter = mock.Mock()
    c.session = mock.Mock()
    c.http_timeout = 10
    c.normalize_url = lambda u: u
    c._record_context_finding = mock.Mock()

    finding = HPPFinding(
        technique=HPPTechnique.GATEWAY_DRIFT,
        precedence=HPPPrecedence.BOTH,
        marker_a="hppAAA",
        marker_b="hppBBB",
        confidence=85,
        evidence="polluted shape differs from both canonical",
    )

    endpoint = {'url': 'https://example.com/search', 'method': 'GET',
                'parameters': [{'name': 'q'}]}
    param = {'name': 'q'}

    with mock.patch(
        'core.crawler.smart_vuln_crawler2.probe_and_confirm_hpp',
        return_value=finding,
    ):
        c._hpp_context_scan_once(endpoint, param)

    c._record_context_finding.assert_called_once()
    args, _ = c._record_context_finding.call_args
    assert args[0] == 'hpp'


def test_no_finding_nothing_recorded():
    """The None case still no-ops (unchanged behavior)."""
    from core.crawler.smart_vuln_crawler2 import SmartCrawler

    c = SmartCrawler.__new__(SmartCrawler)
    c._hpp_fingerprinted = set()
    c._is_circuit_broken = lambda *a, **kw: False
    c.rate_limiter = mock.Mock()
    c.session = mock.Mock()
    c.http_timeout = 10
    c.normalize_url = lambda u: u
    c._record_context_finding = mock.Mock()

    endpoint = {'url': 'https://example.com/search', 'method': 'GET',
                'parameters': [{'name': 'q'}]}
    param = {'name': 'q'}

    with mock.patch(
        'core.crawler.smart_vuln_crawler2.probe_and_confirm_hpp',
        return_value=None,
    ):
        c._hpp_context_scan_once(endpoint, param)

    c._record_context_finding.assert_not_called()


# ======================================================= RCE LEGACY BOUND


@pytest.mark.parametrize("payload,observed,should_confirm", [
    # Vidaxl FPs from live log: constant 410KB page, variable latency
    ('& sleep 1', 5.0, False),    # observed >> band [0.5, 3.0]
    ('& sleep 5', 4.5, True),     # in-band [4.5, 7.5] → real
    ('& sleep 10', 10.0, False),  # N=10 >= HTTP_TIMEOUT_S → categorical reject
    ('& sleep 15', 12.0, False),  # N=15 >= HTTP_TIMEOUT_S → categorical reject
    # Real positive
    ('; sleep 5', 5.3, True),     # in-band [4.5, 7.5]
    ('| sleep 3', 3.2, True),     # in-band [2.5, 4.5]
    # Trivially "confirmed" by the OLD rule (>=N*0.8)
    ('& sleep 1', 0.9, True),     # 0.9s on sleep 1 → in-band [0.5, 3.0]
    ('& sleep 1', 3.5, False),    # above band → denied
])
def test_rce_time_bound_vidaxl_cases(payload, observed, should_confirm):
    N = _parse_time_payload_duration(payload)
    assert N is not None, f"parser failed to extract N from {payload!r}"
    confirmed, _ = _time_based_confirms(N, observed)
    assert confirmed == should_confirm, (
        f"{payload!r} observed={observed}s: expected "
        f"confirm={should_confirm}, got {confirmed}"
    )


def test_rce_legacy_ping_c_still_uses_permissive_fallback():
    """``ping -c N`` is Unix-specific; the RCE parser only handles ``ping -n``
    (Windows). The legacy crawler regex still catches it with the permissive
    N*0.8 rule — that's the intended fallback branch."""
    # Parser returns None for -c
    assert _parse_time_payload_duration("; ping -c 5 127.0.0.1") is None


def test_rce_legacy_unparseable_keeps_old_rule():
    """Shell-substituted delays (no literal N) keep the legacy branch."""
    assert _parse_time_payload_duration("; sleep $((1+4))") is None


# ======================================================= INTEGRATION SMOKE


def test_rce_legacy_branch_rejects_vidaxl_sleep_1():
    """End-to-end: analyze_response_for_vulnerability with payload=``& sleep 1``
    and response_time=5 (the Magento-search FP shape) must NOT return True via
    the legacy check. The old rule confirmed because 5 >= 1*0.8."""
    from core.crawler.smart_vuln_crawler2 import SmartCrawler

    c = SmartCrawler.__new__(SmartCrawler)
    c.vuln_verifier = None  # skip verifier gate; test ONLY the legacy branch
    c.verbose = False
    c.target_url = 'https://example.com'

    resp = mock.Mock()
    resp.status_code = 200
    resp.text = "<html>product search page</html>" * 200

    result = c.analyze_response_for_vulnerability(
        response=resp,
        payload='& sleep 1',
        vuln_type='rce',
        bypass=None,
        baseline_response="<html>product search page</html>" * 200,
        response_time=5.0,
    )
    assert result is False


def test_rce_legacy_branch_confirms_real_sleep_5():
    """Same end-to-end path: ``& sleep 5`` with response_time=5.3s IS a
    real timing oracle (within band [4.5, 7.5])."""
    from core.crawler.smart_vuln_crawler2 import SmartCrawler

    c = SmartCrawler.__new__(SmartCrawler)
    c.vuln_verifier = None
    c.verbose = False
    c.target_url = 'https://example.com'

    resp = mock.Mock()
    resp.status_code = 200
    resp.text = "<html>ok</html>"

    result = c.analyze_response_for_vulnerability(
        response=resp,
        payload='& sleep 5',
        vuln_type='rce',
        bypass=None,
        baseline_response="<html>ok</html>",
        response_time=5.3,
    )
    assert result is True
