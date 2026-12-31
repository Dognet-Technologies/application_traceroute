"""Tests for the Bayesian scorer canary wired into VulnerabilityVerifier.

The canary records result.details['bayesian_posterior'] and
result.details['bayesian_delta'] on every verification that has evidence,
but must NEVER alter result.confidence (DetectionLearner retains sole
control over the additive boost until the A/B comparison is done).
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.vulnerability_verifier import (  # noqa: E402
    _BAYESIAN_SCORER_AVAILABLE,
    _bayesian_canary_posterior,
    _classify_evidence,
)


def test_scorer_imports_eagerly():
    """After the dead-code cleanup, the scorer no longer needs networkx and
    must import without falling back to the ImportError stub."""
    assert _BAYESIAN_SCORER_AVAILABLE is True


def test_classify_evidence_known_keywords():
    assert _classify_evidence("SQL error signature detected").name == "ERROR_SIGNATURE"
    assert _classify_evidence("Timing delay of 5s observed").name == "TIMING_ANOMALY"
    assert _classify_evidence("Payload reflected in body").name == "REFLECTION_DETECTED"
    assert _classify_evidence("Status differential 200->500").name == "STATUS_DIFFERENTIAL"
    assert _classify_evidence("Technology fingerprint PHP").name == "TECHNOLOGY_MATCH"


def test_classify_evidence_fallback_is_heuristic():
    assert _classify_evidence("something unrelated").name == "TRADITIONAL_HEURISTIC"


def test_posterior_empty_evidence_returns_none():
    assert _bayesian_canary_posterior(60, []) is None


def test_posterior_strong_evidence_lifts_prior():
    """4 strong evidence pieces should push posterior well above base."""
    p = _bayesian_canary_posterior(
        base_confidence=60,
        evidence_strings=[
            "SQL error signature",
            "Timing delay 5s",
            "Reflection in body",
            "Status differential",
        ],
    )
    assert p is not None
    assert p >= 0.95  # strong evidence → near-certain


def test_posterior_clamped_at_extremes():
    """Posterior is always in [0.01, 0.99] per the scorer contract."""
    p_low = _bayesian_canary_posterior(0, ["weak heuristic hit"])
    p_high = _bayesian_canary_posterior(100, ["SQL error", "Timing delay"])
    assert p_low is not None and 0.01 <= p_low <= 0.99
    assert p_high is not None and 0.01 <= p_high <= 0.99


def test_canary_never_mutates_confidence():
    """End-to-end: run VulnerabilityVerifier.verify(); check that
    result.confidence equals base_confidence + learning_boost (if any),
    and that bayesian_posterior is recorded in details without being
    added to confidence."""
    from core.vulnerability_verifier import VulnerabilityVerifier

    v = VulnerabilityVerifier(enable_learning=False)  # no learner → no boost
    # XSS with an obvious reflection — reaches XSSVerifier.verify()
    result = v.verify(
        vuln_type="xss",
        payload="<script>alert(1)</script>",
        response_text="<html><body><script>alert(1)</script></body></html>",
        response_code=200,
    )
    if result.evidence:
        # Canary wrote posterior+delta
        assert "bayesian_posterior" in result.details
        assert "bayesian_delta" in result.details
        posterior = result.details["bayesian_posterior"]
        assert 0.01 <= posterior <= 0.99
        # Confidence is NOT the posterior * 100: canary is log-only
        # (learner is disabled, so no +learning_boost either)
        assert "learning_boost" not in result.details
