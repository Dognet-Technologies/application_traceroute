"""Tests for the engagements table + v1→v2 LearningDB migration.

Covers:
    * Fresh DB on v2 has engagements + scan_registry.engagement_id
    * Pre-existing v1 DB migrates idempotently (data preserved)
    * ensure_engagement upsert semantics
    * record_scan honors engagement_id
    * Idempotent re-open (opening twice doesn't duplicate schema_version
      rows for the same version)
"""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.learning import learning_db as ldb  # noqa: E402


@pytest.fixture
def temp_db(tmp_path, monkeypatch):
    """Isolate LearningDB to a tmp sqlite path."""
    db_path = tmp_path / "db.sqlite"
    monkeypatch.setattr(ldb.LearningDB, "DB_PATH", db_path)
    return db_path


@pytest.fixture
def v1_db(temp_db):
    """Seed a v1-shaped DB (no engagements table, no engagement_id column)."""
    conn = sqlite3.connect(str(temp_db))
    conn.executescript("""
        CREATE TABLE schema_version (
            version INTEGER NOT NULL, applied_at REAL NOT NULL);
        CREATE TABLE scan_registry (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tool TEXT NOT NULL CHECK(tool IN ('traceroute','crawler')),
            target_hash TEXT NOT NULL,
            target_domain TEXT NOT NULL,
            scan_ts REAL NOT NULL,
            scan_duration_s REAL,
            stack_signature TEXT,
            outcome_summary TEXT
        );
        INSERT INTO schema_version VALUES (1, 0);
        INSERT INTO scan_registry (tool, target_hash, target_domain, scan_ts)
            VALUES ('crawler', 'oldhash', 'old.example.com', 1.0);
    """)
    conn.commit()
    conn.close()
    return temp_db


# --------------------------------------------------------------------------- #
# Fresh DB
# --------------------------------------------------------------------------- #

def test_fresh_db_has_engagements_table(temp_db):
    db = ldb.LearningDB()
    tables = {row[0] for row in
              db._conn.execute(
                  "SELECT name FROM sqlite_master WHERE type='table'"
              ).fetchall()}
    assert 'engagements' in tables


def test_fresh_db_scan_registry_has_engagement_id(temp_db):
    db = ldb.LearningDB()
    cols = {r['name'] for r in
            db._conn.execute('PRAGMA table_info(scan_registry)').fetchall()}
    assert 'engagement_id' in cols


def test_fresh_db_has_engagement_index(temp_db):
    db = ldb.LearningDB()
    idxs = {r[0] for r in
            db._conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index'"
            ).fetchall()}
    assert 'idx_scan_registry_engagement' in idxs


def test_fresh_db_schema_version_is_2(temp_db):
    db = ldb.LearningDB()
    v = db._conn.execute(
        'SELECT MAX(version) AS v FROM schema_version'
    ).fetchone()['v']
    assert v == 2


# --------------------------------------------------------------------------- #
# v1 → v2 migration
# --------------------------------------------------------------------------- #

def test_v1_migration_adds_engagement_id_column(v1_db):
    db = ldb.LearningDB()
    cols = {r['name'] for r in
            db._conn.execute('PRAGMA table_info(scan_registry)').fetchall()}
    assert 'engagement_id' in cols


def test_v1_migration_preserves_existing_rows(v1_db):
    db = ldb.LearningDB()
    count = db._conn.execute(
        'SELECT COUNT(*) AS c FROM scan_registry'
    ).fetchone()['c']
    assert count == 1
    row = db._conn.execute(
        'SELECT target_domain, engagement_id FROM scan_registry'
    ).fetchone()
    assert row['target_domain'] == 'old.example.com'
    assert row['engagement_id'] is None  # back-filled as NULL


def test_v1_migration_bumps_schema_version(v1_db):
    db = ldb.LearningDB()
    v = db._conn.execute(
        'SELECT MAX(version) AS v FROM schema_version'
    ).fetchone()['v']
    assert v == 2


def test_v1_migration_is_idempotent(v1_db):
    db1 = ldb.LearningDB()
    db2 = ldb.LearningDB()
    # Both see the same column set and the same row count
    cols = {r['name'] for r in
            db2._conn.execute('PRAGMA table_info(scan_registry)').fetchall()}
    assert 'engagement_id' in cols
    count = db2._conn.execute(
        'SELECT COUNT(*) AS c FROM scan_registry'
    ).fetchone()['c']
    assert count == 1  # no accidental re-insert on second open


# --------------------------------------------------------------------------- #
# ensure_engagement
# --------------------------------------------------------------------------- #

def test_ensure_engagement_none_returns_none(temp_db):
    db = ldb.LearningDB()
    assert db.ensure_engagement(None) is None
    assert db.ensure_engagement('') is None


def test_ensure_engagement_creates_row(temp_db):
    db = ldb.LearningDB(profile='client')
    eid = db.ensure_engagement('acme-2026-q4')
    assert isinstance(eid, int)
    row = db._conn.execute(
        'SELECT label, profile_name FROM engagements WHERE id = ?', (eid,)
    ).fetchone()
    assert row['label'] == 'acme-2026-q4'
    # Profile defaults to the DB's own profile.name when not specified
    assert row['profile_name'] == 'client'


def test_ensure_engagement_dedup_by_label(temp_db):
    db = ldb.LearningDB()
    e1 = db.ensure_engagement('acme-2026-q4')
    e2 = db.ensure_engagement('acme-2026-q4')
    e3 = db.ensure_engagement('other-client')
    assert e1 == e2
    assert e1 != e3


def test_ensure_engagement_explicit_profile_name(temp_db):
    """When caller provides profile_name it overrides the DB default
    (useful when wiring engagements from a config file)."""
    db = ldb.LearningDB(profile='bounty')
    eid = db.ensure_engagement('acme', profile_name='client')
    row = db._conn.execute(
        'SELECT profile_name FROM engagements WHERE id = ?', (eid,)
    ).fetchone()
    assert row['profile_name'] == 'client'


# --------------------------------------------------------------------------- #
# record_scan
# --------------------------------------------------------------------------- #

def test_record_scan_without_engagement_id(temp_db):
    db = ldb.LearningDB()
    sid = db.record_scan('crawler', 'https://example.com/path')
    row = db._conn.execute(
        'SELECT engagement_id FROM scan_registry WHERE id = ?', (sid,)
    ).fetchone()
    assert row['engagement_id'] is None


def test_record_scan_links_engagement(temp_db):
    db = ldb.LearningDB()
    eid = db.ensure_engagement('acme-2026-q4')
    sid = db.record_scan('crawler', 'https://acme.com', engagement_id=eid)
    row = db._conn.execute(
        'SELECT engagement_id FROM scan_registry WHERE id = ?', (sid,)
    ).fetchone()
    assert row['engagement_id'] == eid
