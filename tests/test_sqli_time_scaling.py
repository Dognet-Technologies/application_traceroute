"""Tests for the bounded time-based SQLi verifier.

Reproduces the vidaxl.it live log: five SLEEP(5) payloads on csrf_token,
four observed at ~1.4s and one at 8.99s. The 8.99s one was 'confirmed'
by the old threshold*0.8 heuristic. After the bound-against-requested-
delay fix: none of the five would confirm (they're all outside the
SLEEP(5) expected band [4.5, 7.5]).
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.vulnerability_verifier import (  # noqa: E402
    HTTP_TIMEOUT_S,
    SQLiVerifier,
    _parse_sqli_sleep_duration,
    _time_based_confirms,
)


# --------------------------------------------------------------------------- #
# Duration parser
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("payload,expected", [
    ("' OR SLEEP(5)--", 5),
    ("' AND SLEEP(10)--", 10),
    ("1 OR SLEEP(3)", 3),
    ("' AND (SELECT * FROM (SELECT(SLEEP(5)))x)--", 5),
    ("'; SELECT pg_sleep(7);--", 7),
    ("' OR pg_sleep( 15 )--", 15),
    ("'; WAITFOR DELAY '0:0:5'--", 5),
    ("'; waitfor delay '00:00:10'", 10),
])
def test_parse_sqli_duration_known_dialects(payload, expected):
    assert _parse_sqli_sleep_duration(payload) == expected


@pytest.mark.parametrize("payload", [
    "' OR 1=1--",                              # no time call
    "DBMS_PIPE.RECEIVE_MESSAGE('a', 5)",       # Oracle timeout (second arg)
    "' OR SLEEP(N)--",                         # non-numeric placeholder
])
def test_parse_sqli_duration_returns_none(payload):
    assert _parse_sqli_sleep_duration(payload) is None


def test_parse_sqli_duration_inner_wins_in_nested_sleep():
    """SLEEP(SLEEP(5)) — inner SLEEP(5) fires; outer waits on its result
    (NULL after 5s) and returns immediately. Parsing the inner integer
    is the right approximation; the regex finds it first naturally."""
    assert _parse_sqli_sleep_duration("' OR SLEEP(SLEEP(5))--") == 5


# --------------------------------------------------------------------------- #
# Shared time-based verdict helper
# --------------------------------------------------------------------------- #

def test_time_based_confirms_within_band():
    ok, _ = _time_based_confirms(5, 5.2)
    assert ok


def test_time_based_rejects_below_lower_bound():
    ok, reason = _time_based_confirms(5, 1.4)
    assert not ok
    assert 'did not execute' in reason


def test_time_based_rejects_above_upper_bound():
    ok, reason = _time_based_confirms(5, 8.99)
    assert not ok
    assert 'app latency' in reason or 'expected' in reason


def test_time_based_rejects_sleep_ge_http_timeout():
    ok, reason = _time_based_confirms(HTTP_TIMEOUT_S, 12.0)
    assert not ok
    assert 'HTTP timeout' in reason


def test_time_based_none_requested_is_legacy():
    ok, reason = _time_based_confirms(None, 20.0)
    assert not ok
    assert reason == 'legacy-threshold'


# --------------------------------------------------------------------------- #
# SQLiVerifier Check 3 end-to-end
# --------------------------------------------------------------------------- #

def _verify(payload: str, response_time: float, response_text: str = ""):
    v = SQLiVerifier()
    return v.verify(
        payload=payload,
        response_text=response_text,
        response_code=200,
        baseline_response=None,
        response_time=response_time,
    )


def test_vidaxl_sleep5_at_1_4s_denied():
    """Four of the five vidaxl probes observed ~1.4s on SLEEP(5)."""
    r = _verify("' OR SLEEP(5)--", response_time=1.4)
    assert any('denied' in e.lower() and 'sleep(5' in e.lower()
               for e in r.evidence)
    # The check-3 time branch contributes zero confidence when denied.
    # Other SQLi checks (reflection/error signature) are inactive on
    # an empty response body, so the verifier total stays under threshold.
    assert not r.is_vulnerable


def test_vidaxl_sleep5_at_8_99s_denied():
    """The fifth vidaxl probe observed 8.99s on SLEEP(5) — above the
    +50% upper bound (= 7.5). Old code confirmed; new code rejects."""
    r = _verify("' OR SLEEP(5)--", response_time=8.99)
    assert any('denied' in e.lower() and ('sleep(5' in e.lower() or
                                            'HTTP timeout' in e)
               for e in r.evidence)
    assert not r.is_vulnerable


def test_genuine_sleep5_at_5_3s_confirmed():
    """Real SLEEP(5) → ~5.3s is inside [4.5, 7.5]."""
    r = _verify("' OR SLEEP(5)--", response_time=5.3)
    assert any('confirmed' in e.lower() for e in r.evidence)


def test_sqli_sleep_at_http_timeout_denied_categorically():
    """SLEEP(N) with N >= HTTP_TIMEOUT_S would always trigger urllib3
    retry; the elapsed time is a retry artifact, never shell/DB delay."""
    r = _verify(f"' OR SLEEP({HTTP_TIMEOUT_S})--", response_time=12.0)
    assert any('HTTP timeout' in e and 'denied' in e for e in r.evidence)
    assert not r.is_vulnerable


def test_waitfor_delay_dialect_also_bounded():
    """MSSQL dialect goes through the same bounds."""
    r = _verify("'; WAITFOR DELAY '0:0:5'--", response_time=1.4)
    assert any('denied' in e.lower() for e in r.evidence)


def test_pg_sleep_dialect_also_bounded():
    r = _verify("'; SELECT pg_sleep(5);--", response_time=1.4)
    assert any('denied' in e.lower() for e in r.evidence)


def test_boolean_payload_never_yields_timing_evidence():
    """Guard A (PR #173): a payload without SLEEP/WAITFOR/BENCHMARK cannot
    produce timing evidence, regardless of how slow the response was.
    Live vidaxl FP (``") or true--`` → 6.58s was being confirmed).
    """
    r = _verify("' OR 1=1--", response_time=10.0)  # no sleep at all
    assert not any('Slow response time' in e for e in r.evidence)
    assert not any('Time-based SQLi confirmed' in e for e in r.evidence)


def test_benchmark_payload_still_uses_legacy_threshold_when_no_baseline():
    """A time-injecting payload (BENCHMARK) with no parseable SLEEP(N) and
    no baseline_response_time falls back to the legacy >5s rule."""
    r = _verify("' AND benchmark(1000000,MD5(1))--", response_time=10.0)
    assert any('Slow response time' in e for e in r.evidence)
