"""Tests for LearningDB profile observability — stage 2 final piece.

Verifies:
    * Non-default profile logs at INFO on construction
    * Default profile stays silent at INFO
    * describe_profile() renders the one-liner with half-life
    * get_prior counters increment correctly for dynamic vs fallback
    * get_prior dynamic path emits DEBUG log with profile name
"""

from __future__ import annotations

import logging
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.learning import learning_db as ldb  # noqa: E402


@pytest.fixture
def temp_db(tmp_path, monkeypatch):
    db_path = tmp_path / "db.sqlite"
    monkeypatch.setattr(ldb.LearningDB, "DB_PATH", db_path)
    return db_path


# --------------------------------------------------------------------------- #
# describe_profile
# --------------------------------------------------------------------------- #

def test_describe_profile_default(temp_db):
    db = ldb.LearningDB()
    desc = db.describe_profile()
    # Must contain profile name, both weights and lambda — order not asserted
    # beyond "name comes first" so we don't lock the format too tight.
    assert desc.startswith('bounty')
    assert 'self=1.0' in desc
    assert 'other=0.3' in desc
    assert 'lambda=0.03' in desc
    assert 'half-life=' in desc


def test_describe_profile_client(temp_db):
    db = ldb.LearningDB(profile='client')
    desc = db.describe_profile()
    assert desc.startswith('client')
    assert 'other=0.1' in desc
    assert 'lambda=0.003' in desc
    # Client half-life ≈ 230 days — allow a wide window, we just want it
    # to be "a lot longer" than bounty's ~23d.
    import re
    m = re.search(r'half-life=(\d+)', desc)
    assert m is not None
    assert int(m.group(1)) > 100


# --------------------------------------------------------------------------- #
# Init-time logging
# --------------------------------------------------------------------------- #

def test_non_default_profile_logs_info(temp_db, caplog):
    with caplog.at_level(logging.INFO, logger=ldb.logger.name):
        ldb.LearningDB(profile='client')
    msgs = [r.getMessage() for r in caplog.records if r.levelno == logging.INFO]
    assert any('Learning profile' in m and 'client' in m for m in msgs)


def test_default_profile_silent_at_info(temp_db, caplog):
    with caplog.at_level(logging.INFO, logger=ldb.logger.name):
        ldb.LearningDB()
    info_msgs = [r.getMessage() for r in caplog.records if r.levelno == logging.INFO]
    assert not any('Learning profile' in m for m in info_msgs), \
        f"default profile should be silent at INFO, got: {info_msgs}"


def test_default_profile_still_logs_at_debug(temp_db, caplog):
    with caplog.at_level(logging.DEBUG, logger=ldb.logger.name):
        ldb.LearningDB()
    debug_msgs = [r.getMessage() for r in caplog.records
                  if r.levelno == logging.DEBUG]
    assert any('Learning profile' in m and 'bounty' in m for m in debug_msgs)


# --------------------------------------------------------------------------- #
# Prior stats counters
# --------------------------------------------------------------------------- #

def test_prior_stats_start_empty(temp_db):
    db = ldb.LearningDB()
    assert db.get_prior_stats() == {
        'dynamic': 0, 'fallback': 0, 'total': 0, 'hit_rate': 0.0,
    }


def test_prior_stats_count_fallback(temp_db):
    db = ldb.LearningDB()
    # No row in priors_snapshot — all 3 calls fall back.
    db.get_prior('some.key', 0.5)
    db.get_prior('another.key', 0.7)
    db.get_prior('third.key', 0.9)
    stats = db.get_prior_stats()
    assert stats['dynamic'] == 0
    assert stats['fallback'] == 3
    assert stats['total'] == 3
    assert stats['hit_rate'] == 0.0


def test_prior_stats_count_dynamic(temp_db, caplog):
    db = ldb.LearningDB(profile='client')
    # Seed a dynamic prior directly into priors_snapshot.
    now = time.time()
    with db._conn:
        db._conn.execute(
            'INSERT INTO priors_snapshot '
            '(prior_key, tool, value_mean, value_std, n_samples, '
            ' regime, static_fallback, updated_at) '
            'VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
            ('crawler.timing.baseline', 'crawler', 0.42,
             0.05, 100.0, 'dynamic', 0.99, now)
        )
    with caplog.at_level(logging.DEBUG, logger=ldb.logger.name):
        got = db.get_prior('crawler.timing.baseline', 0.99)
    assert got == pytest.approx(0.42)
    stats = db.get_prior_stats()
    assert stats['dynamic'] == 1
    assert stats['fallback'] == 0
    assert stats['hit_rate'] == 1.0
    # DEBUG log carries prior key and profile name for audit
    debug_msgs = [r.getMessage() for r in caplog.records
                  if r.levelno == logging.DEBUG]
    assert any('crawler.timing.baseline' in m and 'client' in m
               for m in debug_msgs)


def test_prior_stats_mixed_hit_rate(temp_db):
    db = ldb.LearningDB()
    now = time.time()
    with db._conn:
        db._conn.execute(
            'INSERT INTO priors_snapshot '
            '(prior_key, tool, value_mean, value_std, n_samples, '
            ' regime, static_fallback, updated_at) '
            'VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
            ('hit.key', 'crawler', 0.5, 0.0, 50.0, 'dynamic', 0.1, now)
        )
    db.get_prior('hit.key', 0.1)         # dynamic
    db.get_prior('miss.one', 0.1)        # fallback
    db.get_prior('miss.two', 0.2)        # fallback
    db.get_prior('hit.key', 0.1)         # dynamic
    stats = db.get_prior_stats()
    assert stats == {
        'dynamic': 2, 'fallback': 2, 'total': 4, 'hit_rate': 0.5,
    }
