"""Tests for the three SQLi verifier FP guards (PR #173, vidaxl live FPs).

Live log reproduction on https://www.vidaxl.it/g/6964/... showed the
SQLi verifier was confirming with confidence 60% on:

  * ``") or true--``             → 6.58s (boolean payload, flagged "time-based")
  * ``") or ("x")=("x``          → 7.47s (boolean payload)
  * ``" or ""^"``                → 12.97s (boolean payload)
  * ``") and 0=benchmark(...)``  → 5.19-12.74s (within endpoint jitter)
  * ``waitfor delay '0:0:20'``   → 10.44s (HTTP retry artifact)
  * ``""``                       → fast, "significantly different" only

All are FPs on a Demandware /g/... product page replying in 5-12s
naturally. The three guards below kill them without touching real TPs.

Guard A: _payload_is_time_based(payload) — timing evidence requires the
payload to contain SLEEP/WAITFOR/BENCHMARK; boolean payloads are silent.

Guard B: baseline_response_time — timing evidence requires observed >=
max(baseline*2.5, baseline+3); a flat >5s threshold no longer triggers
on naturally slow endpoints.

Guard C: baseline_similarity_floor — similarity evidence requires the
response to be MORE different than the endpoint's natural jitter floor
(measured from two baseline probes).
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.vulnerability_verifier import (  # noqa: E402
    SQLiVerifier,
    VulnerabilityVerifier,
    _payload_is_time_based,
)


BASELINE = "<html>product listing</html>" * 10
RESPONSE = "<html>product listing jitter</html>" * 10


# ---------------------------------------------------------------- Guard A


@pytest.mark.parametrize("payload,expected", [
    ('") or true--', False),
    ('") or ("x")=("x', False),
    ('" or ""^"', False),
    ('" or ""*"', False),
    ("' OR 1=1--", False),
    ('""', False),
    ('', False),
    (None, False),
    # Time-injecting
    ("'; SLEEP(5)--", True),
    ("'; pg_sleep(3)--", True),
    ("') and benchmark(3000000,MD5(1))#", True),
    ("; WAITFOR DELAY '0:0:5'--", True),
    ("'||dbms_lock.sleep(5)||'", True),
    ("'||dbms_pipe.receive_message('a',5)||'", True),
])
def test_payload_is_time_based(payload, expected):
    assert _payload_is_time_based(payload) is expected


def test_boolean_payload_slow_response_is_not_evidence():
    """Vidaxl FP: `") or true--` → 6.58s on Demandware was confirmed."""
    v = SQLiVerifier()
    r = v.verify('") or true--', RESPONSE, 200,
                 baseline_response=BASELINE, response_time=6.58,
                 baseline_response_time=5.5)
    assert not r.is_vulnerable
    # Must not contain any timing evidence
    assert not any("time-based" in ev.lower() or "slow response" in ev.lower()
                   for ev in r.evidence)


def test_xor_payload_slow_response_is_not_evidence():
    """Vidaxl FP: `" or ""^"` → 12.97s (XOR, boolean)."""
    v = SQLiVerifier()
    r = v.verify('" or ""^"', RESPONSE, 200,
                 baseline_response=BASELINE, response_time=12.97,
                 baseline_response_time=8.0)
    assert not r.is_vulnerable


# ---------------------------------------------------------------- Guard B


def test_timing_needs_to_beat_baseline_multiplier():
    """5.19s on a 5.5s baseline = zero delta → denied."""
    v = SQLiVerifier()
    r = v.verify('") and 0=benchmark(3000000,MD5(1))--',
                 RESPONSE, 200,
                 baseline_response=BASELINE, response_time=5.19,
                 baseline_response_time=5.5)
    assert not r.is_vulnerable


def test_benchmark_timing_confirms_when_clearly_above_baseline():
    v = SQLiVerifier()
    # baseline 1s, observed 10s → way over max(2.5, baseline+3) = 4s
    r = v.verify('") and 0=benchmark(50000000,MD5(1))--',
                 RESPONSE, 200,
                 baseline_response=BASELINE, response_time=10.0,
                 baseline_response_time=1.0)
    # Timing evidence must be present (confidence may or may not clear 50)
    assert any("vs baseline" in ev for ev in r.evidence)
    assert r.confidence >= 40


def test_benchmark_without_baseline_uses_legacy_threshold():
    """Backward compat: no baseline_response_time → flat >5s still works."""
    v = SQLiVerifier()
    r = v.verify('") and 0=benchmark(3000000,MD5(1))--',
                 RESPONSE, 200,
                 baseline_response=BASELINE, response_time=7.0)
    assert any("Slow response time" in ev for ev in r.evidence)
    assert r.confidence >= 40


def test_waitfor_20s_observed_10s_is_retry_artifact():
    """Vidaxl FP: WAITFOR DELAY 20s → urllib3 retry at ~10s."""
    v = SQLiVerifier()
    r = v.verify("',NULL) waitfor delay '0:0:20' --",
                 RESPONSE, 200,
                 baseline_response=BASELINE, response_time=10.44,
                 baseline_response_time=5.5)
    assert not r.is_vulnerable
    assert any("denied" in ev.lower() for ev in r.evidence)


def test_sleep_in_band_but_within_baseline_jitter_is_denied():
    """SLEEP(5) observed 5.3s on baseline 5.0s: within jitter, not real."""
    v = SQLiVerifier()
    r = v.verify("'; SLEEP(5)--", RESPONSE, 200,
                 baseline_response=BASELINE, response_time=5.3,
                 baseline_response_time=5.0)
    assert not r.is_vulnerable


def test_sleep_in_band_clearly_above_baseline_confirms():
    """SLEEP(5) observed 5.3s on baseline 1.0s: real delta, confirmed."""
    v = SQLiVerifier()
    r = v.verify("'; SLEEP(5)--", RESPONSE, 200,
                 baseline_response=BASELINE, response_time=5.3,
                 baseline_response_time=1.0)
    assert any("Time-based SQLi confirmed" in ev for ev in r.evidence)
    assert r.confidence >= 40


# ---------------------------------------------------------------- Guard C


def test_similarity_below_jitter_floor_is_not_evidence():
    """Noisy endpoint: two baseline probes scored 0.4 → 0.18 is within jitter."""
    v = SQLiVerifier()
    # Need a non-similar response for similarity to compute low
    different = "<html>totally unrelated page</html>" * 10
    r = v.verify("' OR 1=1--", different, 200,
                 baseline_response=BASELINE, response_time=0.5,
                 baseline_response_time=0.5,
                 baseline_similarity_floor=0.4)
    # Similarity < 0.3 (floor 0.4 - 0.1 margin) required for evidence;
    # if not below the strict margin, no similarity evidence.
    sim_evs = [ev for ev in r.evidence if "similarity" in ev.lower()]
    for ev in sim_evs:
        assert "floor: 0.40" in ev


def test_default_similarity_floor_preserves_legacy_behavior():
    v = SQLiVerifier()
    different = "<html>x</html>" * 5
    r = v.verify("' OR 1=1--", different, 200,
                 baseline_response=BASELINE, response_time=0.5)
    # default floor 0.7 - 0.1 = 0.6, similarity will be very low → evidence
    assert any("significantly different" in ev for ev in r.evidence)


# ---------------------------------------------------------------- Dispatcher


def test_vulnerability_verifier_threads_kwargs_to_sqli():
    vv = VulnerabilityVerifier(enable_learning=False)
    r = vv.verify(
        vuln_type='sqli',
        payload='") or true--',
        response_text=RESPONSE,
        response_code=200,
        baseline_response=BASELINE,
        response_time=6.58,
        baseline_response_time=5.5,
    )
    assert not r.is_vulnerable


def test_vulnerability_verifier_other_verifiers_unchanged():
    """XSS verifier must ignore the new kwargs (signature unchanged)."""
    vv = VulnerabilityVerifier(enable_learning=False)
    r = vv.verify(
        vuln_type='xss',
        payload='<script>alert(1)</script>',
        response_text='<html><script>alert(1)</script></html>',
        response_code=200,
        baseline_response='<html></html>',
        response_time=0.1,
        baseline_response_time=0.05,
    )
    assert r.is_vulnerable


# ---------------------------------------------------------------- Integration


def test_sql_error_still_confirms_without_baseline_timing():
    v = SQLiVerifier()
    r = v.verify("'", "You have an error in your SQL syntax; check MySQL",
                 200, baseline_response="normal page", response_time=0.1)
    assert r.is_vulnerable
    assert r.confidence >= 60


def test_all_vidaxl_fps_from_log_are_rejected():
    """End-to-end: every payload observed in the vidaxl FP log is denied."""
    v = SQLiVerifier()
    # (payload, observed_time, baseline_time)
    cases = [
        ('") or ("x")=("x', 7.47, 5.5),
        ('") and 0=benchmark(3000000,MD5(1))%20/*', 12.74, 8.0),
        ('") and 0=benchmark(3000000,MD5(1))%20#', 6.01, 5.5),
        ('") and 0=benchmark(3000000,MD5(1))%20--', 5.19, 5.5),
        ('") or true--', 6.58, 5.5),
        ('") or benchmark(10000000,MD5(1))#', 5.5, 5.5),
        (",NULL) waitfor delay '0:0:20' /*", 8.94, 5.5),
        (",NULL,NULL) waitfor delay '0:0:20' --", 9.76, 5.5),
        (",NULL,NULL,NULL) waitfor delay '0:0:20' --", 10.44, 5.5),
        ('"+if(benchmark(3000000,MD5(1)),NULL,NULL),NULL,NULL,NULL) --', 10.77, 8.0),
        ('" or ""^"', 12.97, 8.0),
        ('" or ""*"', 9.64, 8.0),
        ('""', 0.5, 5.5),
    ]
    for payload, observed, baseline in cases:
        r = v.verify(payload, RESPONSE, 200,
                     baseline_response=BASELINE, response_time=observed,
                     baseline_response_time=baseline)
        assert not r.is_vulnerable, (
            f"FP regression: {payload!r} (observed={observed}s, "
            f"base={baseline}s) confidence={r.confidence} "
            f"evidence={r.evidence}"
        )
