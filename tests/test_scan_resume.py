"""Issue #125 — Scan session resume: unit tests for the persistence module."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.session.resume import (
    ScanIdentity,
    SessionState,
    SessionStore,
    build_state,
    default_sessions_dir,
)


# ─── ScanIdentity ────────────────────────────────────────────────────────────

def test_identity_stable_across_option_reordering():
    t = "https://target.example"
    a = ScanIdentity.compute(t, {"rps": 2.0, "depth": 3, "max_pages": 1000})
    b = ScanIdentity.compute(t, {"max_pages": 1000, "depth": 3, "rps": 2.0})
    assert a == b


def test_identity_stable_for_set_vs_list_vuln_types():
    t = "https://x"
    a = ScanIdentity.compute(t, {"enabled_vuln_types": {"xss", "sqli"}})
    b = ScanIdentity.compute(t, {"enabled_vuln_types": ["sqli", "xss"]})
    assert a == b, "sets and reordered lists of enabled types must collapse"


def test_identity_changes_when_target_changes():
    opts = {"depth": 3}
    assert ScanIdentity.compute("https://a", opts) != ScanIdentity.compute(
        "https://b", opts
    )


def test_identity_changes_when_path_scope_toggles():
    t = "https://t"
    a = ScanIdentity.compute(t, {"path_scope": False})
    b = ScanIdentity.compute(t, {"path_scope": True})
    assert a != b, "path_scope alters coverage → must break identity"


def test_identity_float_normalization_collapses_2_vs_2_0():
    t = "https://t"
    a = ScanIdentity.compute(t, {"rps": 2})
    b = ScanIdentity.compute(t, {"rps": 2.0})
    assert a == b


# ─── SessionState round-trip ────────────────────────────────────────────────

def test_state_round_trip_preserves_queue_and_visited(tmp_path):
    state = build_state(
        scan_id="deadbeef",
        target="https://x",
        version="5.19.0",
        config={"rps": 2},
        visited_urls=["https://x/a", "https://x/b"],
        queue_items=[("https://x/c", 1), ("https://x/d", 2)],
        results={"endpoints": [], "vulnerabilities": []},
        pages_processed=2,
        total_findings=0,
    )
    p = SessionStore.save(state, tmp_path / "s.json")
    loaded = SessionStore.load(p)

    assert loaded.scan_id == "deadbeef"
    assert loaded.target == "https://x"
    assert set(loaded.visited_urls) == {"https://x/a", "https://x/b"}
    assert loaded.queue == [["https://x/c", 1], ["https://x/d", 2]]
    assert loaded.pages_processed == 2


def test_save_is_atomic_no_tmp_left_behind(tmp_path):
    """After a successful save, only the final file remains in the dir."""
    state = build_state(
        scan_id="x", target="https://t", version="0", config={},
        visited_urls=[], queue_items=[], results={},
        pages_processed=0, total_findings=0,
    )
    out = tmp_path / "session.json"
    SessionStore.save(state, out)
    files = list(tmp_path.iterdir())
    assert files == [out], (
        f"only the final session file must remain, got {[f.name for f in files]}"
    )


def test_load_forward_compatible_with_missing_optional_fields(tmp_path):
    # Simulate an older session file missing `pages_processed` / `total_findings`.
    p = tmp_path / "old.json"
    p.write_text(json.dumps({
        "scan_id": "abc",
        "target": "https://t",
        "version": "5.19.0",
        "started_at": "2026-01-01T00:00:00",
        "last_save": "2026-01-01T00:00:00",
        "visited_urls": ["https://t/"],
        # no queue, no results, no counters
    }))
    s = SessionStore.load(p)
    assert s.pages_processed == 0
    assert s.total_findings == 0
    assert s.queue == []
    assert s.results == {}


# ─── find_most_recent ───────────────────────────────────────────────────────

def test_find_most_recent_returns_newest_matching_scan_id(tmp_path):
    older = build_state(
        scan_id="same", target="t", version="0", config={},
        visited_urls=[], queue_items=[], results={},
        pages_processed=0, total_findings=0,
    )
    newer = build_state(
        scan_id="same", target="t", version="0", config={},
        visited_urls=[], queue_items=[], results={},
        pages_processed=0, total_findings=0,
    )
    other = build_state(
        scan_id="different", target="t", version="0", config={},
        visited_urls=[], queue_items=[], results={},
        pages_processed=0, total_findings=0,
    )
    a = SessionStore.save(older, tmp_path / "a.json")
    b = SessionStore.save(newer, tmp_path / "b.json")
    SessionStore.save(other, tmp_path / "c.json")

    # Make `b` strictly newer than `a` on disk (mtime resolution on some FS
    # can collapse same-second writes).
    import os, time
    now = time.time()
    os.utime(a, (now - 100, now - 100))
    os.utime(b, (now, now))

    found = SessionStore.find_most_recent("same", sessions_dir=tmp_path)
    assert found == b


def test_find_most_recent_returns_none_when_no_match(tmp_path):
    state = build_state(
        scan_id="one", target="t", version="0", config={},
        visited_urls=[], queue_items=[], results={},
        pages_processed=0, total_findings=0,
    )
    SessionStore.save(state, tmp_path / "x.json")
    assert SessionStore.find_most_recent("other", sessions_dir=tmp_path) is None


def test_find_most_recent_skips_corrupted_files(tmp_path):
    (tmp_path / "bad.json").write_text("{not valid json")
    good = build_state(
        scan_id="good", target="t", version="0", config={},
        visited_urls=[], queue_items=[], results={},
        pages_processed=0, total_findings=0,
    )
    g = SessionStore.save(good, tmp_path / "ok.json")
    assert SessionStore.find_most_recent("good", sessions_dir=tmp_path) == g


def test_default_sessions_dir_under_xdg_cache(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    d = default_sessions_dir()
    assert d == tmp_path / "security-suite" / "sessions"


def test_save_creates_sessions_dir_if_missing(tmp_path):
    nested = tmp_path / "a" / "b" / "c"
    state = build_state(
        scan_id="x", target="t", version="0", config={},
        visited_urls=[], queue_items=[], results={},
        pages_processed=0, total_findings=0,
    )
    out = nested / "s.json"
    SessionStore.save(state, out)
    assert out.exists()
