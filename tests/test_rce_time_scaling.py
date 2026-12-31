"""Tests for the bounded time-based RCE verifier (vidaxl-style FP fix).

Scenarios directly from the live FP log on vidaxl.it /catalogsearch:

    payload   | observed | expected outcome
    sleep 1   | 4.79 s   | denied (observed outside [0.5, 2.5])
    sleep 5   | 4.44 s   | denied (observed below lower bound 4.5)
    sleep 10  | 12.24 s  | denied (duration >= HTTP_TIMEOUT_S)
    sleep 15  | 12.22 s  | denied (duration >= HTTP_TIMEOUT_S)

Plus genuine-RCE cases that must still confirm, and the fallback path
for non-parseable payloads.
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
    RCEVerifier,
    _parse_time_payload_duration,
)


# --------------------------------------------------------------------------- #
# Duration parser
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("payload,expected", [
    ("& sleep 1", 1),
    ("; sleep 5", 5),
    ("& sleep  10 &", 10),
    ("| sleep 15", 15),
    ("& ping -n 10 127.0.0.1 &", 10),
    ("timeout 3", 3),
    ("TIMEOUT 7", 7),                 # case-insensitive
    ("payload with sleep 25 inside", 25),
])
def test_parse_duration_known_payloads(payload, expected):
    assert _parse_time_payload_duration(payload) == expected


@pytest.mark.parametrize("payload", [
    "& sleep $N",                     # shell-substituted
    "echo hello",                      # no time command at all
    "& sleep",                         # missing number
    "& sleep abc",                     # non-numeric
])
def test_parse_duration_returns_none_when_unparseable(payload):
    assert _parse_time_payload_duration(payload) is None


# --------------------------------------------------------------------------- #
# Bounded time-based verifier
# --------------------------------------------------------------------------- #

def _verify(payload: str, response_time: float, response_text: str = ""):
    v = RCEVerifier()
    return v.verify(
        payload=payload,
        response_text=response_text,
        response_code=200,
        baseline_response=None,
        response_time=response_time,
    )


def test_vidaxl_sleep_1_at_4_79s_is_denied():
    """4.79s on sleep(1) is app latency, not shell execution."""
    r = _verify("& sleep 1", response_time=4.79)
    assert not r.is_vulnerable
    assert any('denied' in e.lower() and 'sleep(1' in e for e in r.evidence)


def test_vidaxl_sleep_5_at_4_44s_is_denied():
    """4.44s on sleep(5) is impossible — shell would need >=4.5s."""
    r = _verify("& sleep 5", response_time=4.44)
    assert not r.is_vulnerable
    assert any('denied' in e.lower() and 'sleep(5' in e for e in r.evidence)


def test_sleep_ge_http_timeout_is_denied_regardless_of_time():
    """sleep N with N >= HTTP_TIMEOUT_S can never be confirmed from here —
    a real sleep would always trigger urllib3 retry."""
    r10 = _verify(f"& sleep {HTTP_TIMEOUT_S}", response_time=12.24)
    r15 = _verify(f"& sleep {HTTP_TIMEOUT_S + 5}", response_time=12.22)
    assert not r10.is_vulnerable
    assert not r15.is_vulnerable
    for r in (r10, r15):
        assert any('HTTP timeout' in e and 'denied' in e for e in r.evidence)


def test_genuine_sleep_5_at_5_2s_is_confirmed():
    """Real sleep(5) → observed ~5.2s, within [4.5, 7.5]."""
    r = _verify("& sleep 5", response_time=5.2)
    assert r.is_vulnerable
    assert any('confirmed' in e.lower() and 'sleep(5' in e for e in r.evidence)


def test_genuine_sleep_3_at_3_1s_is_confirmed():
    r = _verify("; sleep 3", response_time=3.1)
    assert r.is_vulnerable
    assert any('confirmed' in e.lower() for e in r.evidence)


def test_genuine_sleep_7_at_8_5s_is_confirmed_with_slack():
    """upper = 7 + max(2, 3.5) = 10.5 → 8.5s still confirmed."""
    r = _verify("& sleep 7", response_time=8.5)
    assert r.is_vulnerable


def test_sleep_5_at_15s_is_denied_as_app_latency():
    """Observed 15s on sleep(5) — way too slow, not shell."""
    r = _verify("& sleep 5", response_time=15.0)
    assert not r.is_vulnerable
    assert any('denied' in e.lower() and 'sleep(5' in e and 'latency' in e.lower()
               for e in r.evidence)


def test_fallback_when_duration_unparseable_keeps_old_heuristic():
    """Payload with 'sleep' but no number: old permissive rule applies."""
    r = _verify("& sleep $TIMEVAR", response_time=5.0)
    assert r.is_vulnerable
    # Legacy evidence string (no 'sleep(...)' payload marker)
    assert any('Time-based RCE confirmed' in e and 'sleep(' not in e
               for e in r.evidence)


def test_fast_sleep_does_not_confirm_when_response_is_too_fast():
    """Baseline: zero response_time must never confirm."""
    r = _verify("& sleep 5", response_time=0.0)
    assert not r.is_vulnerable


def test_non_time_payload_unaffected():
    """A payload without any time command gets no time-based evidence."""
    r = _verify("& whoami", response_time=10.0, response_text="")
    assert not any('Time-based' in e for e in r.evidence)
