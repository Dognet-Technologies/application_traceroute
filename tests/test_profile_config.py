"""Tests for the learning ProfileConfig (stage 2 of disegno-apprendimento).

Covers:
    * ProfileConfig validation invariants
    * Pre-tuned profiles (bounty, client) match their advertised constants
    * get_profile() resolves name, instance, and None
    * LearningDB honors its profile parameter via _calculate_weight
    * Default LearningDB() preserves the historical 1.0 / 0.3 / 0.03 math
"""

from __future__ import annotations

import math
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.learning import (  # noqa: E402
    BOUNTY_PROFILE,
    CLIENT_PROFILE,
    DEFAULT_PROFILE,
    LearningDB,
    PROFILES,
    ProfileConfig,
    get_profile,
)


# --------------------------------------------------------------------------- #
# ProfileConfig invariants
# --------------------------------------------------------------------------- #

def test_bounty_profile_matches_historical_constants():
    """These values are the ones LearningDB used before stage 2.
    Changing them silently would move every existing user's math."""
    assert BOUNTY_PROFILE.target_similarity_self == 1.0
    assert BOUNTY_PROFILE.target_similarity_other == 0.3
    assert BOUNTY_PROFILE.decay_lambda == 0.03


def test_client_profile_uses_long_memory():
    assert CLIENT_PROFILE.target_similarity_other < BOUNTY_PROFILE.target_similarity_other
    assert CLIENT_PROFILE.decay_lambda < BOUNTY_PROFILE.decay_lambda
    # Half-life is log(2)/λ days. Client must be at least an order of magnitude longer.
    bounty_hl = math.log(2) / BOUNTY_PROFILE.decay_lambda
    client_hl = math.log(2) / CLIENT_PROFILE.decay_lambda
    assert client_hl >= 10 * bounty_hl - 1e-6


def test_default_profile_is_bounty():
    assert DEFAULT_PROFILE is BOUNTY_PROFILE


def test_registry_contains_both_profiles():
    assert set(PROFILES.keys()) == {'bounty', 'client'}


def test_profile_rejects_inverted_similarities():
    with pytest.raises(ValueError, match='target_similarity'):
        ProfileConfig(name='bad',
                      target_similarity_self=0.5,
                      target_similarity_other=0.9)


def test_profile_rejects_out_of_range_similarity():
    with pytest.raises(ValueError):
        ProfileConfig(name='bad', target_similarity_other=1.5)


def test_profile_rejects_zero_or_negative_lambda():
    with pytest.raises(ValueError, match='decay_lambda'):
        ProfileConfig(name='bad', decay_lambda=0)
    with pytest.raises(ValueError, match='decay_lambda'):
        ProfileConfig(name='bad', decay_lambda=-0.01)


# --------------------------------------------------------------------------- #
# get_profile resolution
# --------------------------------------------------------------------------- #

def test_get_profile_by_name():
    assert get_profile('bounty') is BOUNTY_PROFILE
    assert get_profile('client') is CLIENT_PROFILE


def test_get_profile_by_instance():
    custom = ProfileConfig(name='custom', decay_lambda=0.01)
    assert get_profile(custom) is custom


def test_get_profile_none_returns_default():
    assert get_profile(None) is DEFAULT_PROFILE


def test_get_profile_unknown_name_raises():
    with pytest.raises(KeyError):
        get_profile('nonexistent')


# --------------------------------------------------------------------------- #
# LearningDB wiring
# --------------------------------------------------------------------------- #

def test_learning_db_default_is_bounty():
    db = LearningDB()
    assert db.profile is BOUNTY_PROFILE


def test_learning_db_accepts_profile_name():
    db = LearningDB(profile='client')
    assert db.profile is CLIENT_PROFILE


def test_learning_db_accepts_profile_instance():
    custom = ProfileConfig(name='custom', decay_lambda=0.015,
                           target_similarity_other=0.2)
    db = LearningDB(profile=custom)
    assert db.profile is custom


def test_bounty_weight_matches_pre_stage2_math():
    """At age=0, same target: weight must be 1.0 (historical invariant)."""
    db = LearningDB(profile=BOUNTY_PROFILE)
    now = time.time()
    assert db._calculate_weight('A', 'A', now) == pytest.approx(1.0, abs=1e-6)


def test_cross_target_weight_lower_for_client_than_bounty():
    """At age=0, different target: client drops more aggressively."""
    bounty_db = LearningDB(profile=BOUNTY_PROFILE)
    client_db = LearningDB(profile=CLIENT_PROFILE)
    now = time.time()
    w_bounty = bounty_db._calculate_weight('A', 'B', now)
    w_client = client_db._calculate_weight('A', 'B', now)
    assert w_bounty == pytest.approx(0.3, abs=1e-6)
    assert w_client == pytest.approx(0.1, abs=1e-6)
    assert w_client < w_bounty


def test_client_profile_preserves_memory_over_months():
    """At 90 days, same target: client should still weight > 0.5,
    while bounty should be < 0.1. This is the whole point of the profile."""
    db_client = LearningDB(profile=CLIENT_PROFILE)
    db_bounty = LearningDB(profile=BOUNTY_PROFILE)
    obs = time.time() - 90 * 86400
    w_client = db_client._calculate_weight('A', 'A', obs)
    w_bounty = db_bounty._calculate_weight('A', 'A', obs)
    assert w_client > 0.5
    assert w_bounty < 0.1


def test_time_decay_respects_profile_lambda():
    """exp(-λ * age_days) must use the profile's own λ, not a global."""
    db = LearningDB(profile=CLIENT_PROFILE)
    obs = time.time() - 100 * 86400
    expected = 1.0 * math.exp(-CLIENT_PROFILE.decay_lambda * 100)
    got = db._calculate_weight('A', 'A', obs)
    assert got == pytest.approx(expected, rel=1e-3)


# --------------------------------------------------------------------------- #
# CLI propagation — SmartCrawler and ApplicationTraceroute
# --------------------------------------------------------------------------- #

def test_smart_crawler_propagates_profile_to_learning_db():
    from core.crawler.smart_vuln_crawler2 import SmartCrawler
    crawler = SmartCrawler('http://localhost', learning_profile='client',
                           engagement='acme-2026-q4')
    assert crawler.learning_profile == 'client'
    assert crawler.engagement == 'acme-2026-q4'
    assert crawler.learning_db is not None
    assert crawler.learning_db.profile is CLIENT_PROFILE


def test_smart_crawler_default_profile_is_bounty():
    """A SmartCrawler built with no learning_profile keeps the historical
    bounty math — nothing in a pre-stage-2 invocation changes."""
    from core.crawler.smart_vuln_crawler2 import SmartCrawler
    crawler = SmartCrawler('http://localhost')
    assert crawler.learning_profile is None
    assert crawler.engagement is None
    assert crawler.learning_db is not None
    assert crawler.learning_db.profile is BOUNTY_PROFILE
