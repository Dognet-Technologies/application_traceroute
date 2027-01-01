"""Resume should skip the traceroute phase when the session file holds a
cached recon snapshot — traceroute is already-completed work on resume."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.session.resume import (
    SessionState,
    SessionStore,
    build_state,
)
from core.fusion.orchestrator import FusionOrchestrator


# ─── SessionState: new fields round-trip ─────────────────────────────────────

def test_session_state_round_trips_recon_snapshot(tmp_path):
    state = build_state(
        scan_id="abc",
        target="https://t",
        version="9.9.9",
        config={"depth": 3},
        visited_urls=["https://t/a"],
        queue_items=[("https://t/b", 1)],
        results={"vulnerabilities": []},
        pages_processed=1,
        total_findings=0,
        recon_stack={"layers": [{"name": "nginx"}]},
        recon_bypasses=[{"target": "https://t", "method": "GET"}],
    )
    p = tmp_path / "s.json"
    SessionStore.save(state, p)
    loaded = SessionStore.load(p)
    assert loaded.recon_stack == {"layers": [{"name": "nginx"}]}
    assert loaded.recon_bypasses == [{"target": "https://t", "method": "GET"}]


def test_session_state_legacy_file_without_recon_loads(tmp_path):
    """A session file written before this PR has no ``recon_*`` fields.
    It must still load, with empty defaults, so upgrades don't strand sessions."""
    legacy = {
        "scan_id": "abc",
        "target": "https://t",
        "version": "9.9.9",
        "started_at": "2027-01-01T00:00:00",
        "last_save": "2027-01-01T00:00:00",
        "config": {},
        "visited_urls": ["https://t/"],
        "queue": [],
        "results": {},
        "pages_processed": 1,
        "total_findings": 0,
    }
    p = tmp_path / "legacy.json"
    p.write_text(json.dumps(legacy))
    loaded = SessionStore.load(p)
    assert loaded.recon_stack == {}
    assert loaded.recon_bypasses == []


# ─── Orchestrator: skip recon on resume ──────────────────────────────────────

class _RecordingRecon:
    def __init__(self, stack=None, bypasses=None):
        self.calls = 0
        self._stack = stack or {"layers": [{"name": "apache"}]}
        self._bypasses = bypasses or []

    def __call__(self, target_url, **kwargs):
        self.calls += 1
        return (self._stack, self._bypasses)


class _StubCrawler:
    def __init__(self, target_url, **kwargs):
        self.target_url = target_url
        # Match the real crawler attributes the orchestrator touches.
        self.wordlist_mapper = None
        self.discovery_mapper = None
        self._resume_recon_stack: dict = {}
        self._resume_recon_bypasses: list = []

    def run(self, **kwargs):
        return {"vulnerabilities": []}

    def print_vulnerabilities(self, results):
        pass


def _make_orch(recon, target="https://t.example"):
    return FusionOrchestrator(
        target,
        recon_runner=recon,
        crawler_factory=lambda t, **kw: _StubCrawler(t, **kw),
        header_fetcher=lambda t: None,
        origin_discoverer=lambda t: {},
    )


def test_orchestrator_runs_recon_when_no_resume(tmp_path):
    recon = _RecordingRecon()
    orch = _make_orch(recon)
    orch.run(crawler_kwargs={"resume_input_path": None})
    assert recon.calls == 1, "no resume → recon must run"


def test_orchestrator_skips_recon_when_snapshot_cached(tmp_path):
    recon = _RecordingRecon()
    # Pre-seed a session file with a recon snapshot.
    state = build_state(
        scan_id="x",
        target="https://t.example",
        version="9.9.9",
        config={},
        visited_urls=[],
        queue_items=[],
        results={},
        pages_processed=0,
        total_findings=0,
        recon_stack={"layers": [{"name": "cached"}]},
        recon_bypasses=[{"target": "https://t.example"}],
    )
    p = tmp_path / "session.json"
    SessionStore.save(state, p)
    orch = _make_orch(recon)
    orch.run(crawler_kwargs={"resume_input_path": str(p)})
    assert recon.calls == 0, "resume with cached recon → traceroute must be skipped"


def test_orchestrator_falls_back_to_recon_when_legacy_session(tmp_path):
    """Resume file written before this PR has empty recon — fall back to live
    recon, don't strand the scan."""
    recon = _RecordingRecon()
    state = build_state(
        scan_id="x",
        target="https://t.example",
        version="9.9.9",
        config={},
        visited_urls=["https://t.example/a"],
        queue_items=[],
        results={},
        pages_processed=1,
        total_findings=0,
        # recon_* defaulted to empty
    )
    p = tmp_path / "legacy.json"
    SessionStore.save(state, p)
    orch = _make_orch(recon)
    orch.run(crawler_kwargs={"resume_input_path": str(p)})
    assert recon.calls == 1, "legacy session without recon → live recon runs"


def test_orchestrator_retries_recon_when_cached_stack_has_empty_layers(tmp_path):
    """`_default_recon_runner` returns `{'layers': []}` on failure (graceful
    degradation). If we cached that and reused it on every resume, a broken
    first-run traceroute would never get another chance. The gate must treat
    empty layers as "no snapshot" and run live recon."""
    recon = _RecordingRecon()
    state = build_state(
        scan_id="x",
        target="https://t.example",
        version="9.9.9",
        config={},
        visited_urls=[],
        queue_items=[],
        results={},
        pages_processed=0,
        total_findings=0,
        recon_stack={"layers": []},     # graceful-failure snapshot
        recon_bypasses=[],
    )
    p = tmp_path / "failed.json"
    SessionStore.save(state, p)
    orch = _make_orch(recon)
    orch.run(crawler_kwargs={"resume_input_path": str(p)})
    assert recon.calls == 1, \
        "empty-layers snapshot must NOT short-circuit recon — retry instead"


def test_orchestrator_falls_back_to_recon_when_file_unreadable(tmp_path):
    recon = _RecordingRecon()
    orch = _make_orch(recon)
    # Point at a file that does not exist.
    orch.run(crawler_kwargs={"resume_input_path": str(tmp_path / "missing.json")})
    assert recon.calls == 1, "unreadable resume file → live recon runs"


def test_orchestrator_stashes_recon_on_crawler_for_next_save(tmp_path):
    """After recon runs (fresh scan), the snapshot must land on the crawler
    so the next periodic save persists it — otherwise the cycle is broken."""
    captured = {}

    class _CapturingCrawler(_StubCrawler):
        def run(self, **kwargs):
            captured["stack"] = self._resume_recon_stack
            captured["bypasses"] = self._resume_recon_bypasses
            return {"vulnerabilities": []}

    recon = _RecordingRecon(
        stack={"layers": [{"name": "nginx"}]},
        bypasses=[{"target": "https://t.example", "method": "GET"}],
    )
    orch = FusionOrchestrator(
        "https://t.example",
        recon_runner=recon,
        crawler_factory=lambda t, **kw: _CapturingCrawler(t, **kw),
        header_fetcher=lambda t: None,
        origin_discoverer=lambda t: {},
    )
    orch.run()
    assert captured["stack"] == {"layers": [{"name": "nginx"}]}
    assert captured["bypasses"] == [{"target": "https://t.example", "method": "GET"}]


def test_orchestrator_stashes_cached_recon_back_onto_crawler(tmp_path):
    """Resume path: cached recon must ALSO be stashed so subsequent saves keep
    carrying it forward — otherwise the next session file would lose it."""
    captured = {}

    class _CapturingCrawler(_StubCrawler):
        def run(self, **kwargs):
            captured["stack"] = self._resume_recon_stack
            captured["bypasses"] = self._resume_recon_bypasses
            return {"vulnerabilities": []}

    recon = _RecordingRecon()
    state = build_state(
        scan_id="x",
        target="https://t.example",
        version="9.9.9",
        config={},
        visited_urls=[],
        queue_items=[],
        results={},
        pages_processed=0,
        total_findings=0,
        recon_stack={"layers": [{"name": "cached"}]},
        recon_bypasses=[{"target": "https://t.example"}],
    )
    p = tmp_path / "s.json"
    SessionStore.save(state, p)
    orch = FusionOrchestrator(
        "https://t.example",
        recon_runner=recon,
        crawler_factory=lambda t, **kw: _CapturingCrawler(t, **kw),
        header_fetcher=lambda t: None,
        origin_discoverer=lambda t: {},
    )
    orch.run(crawler_kwargs={"resume_input_path": str(p)})
    assert recon.calls == 0
    assert captured["stack"] == {"layers": [{"name": "cached"}]}
    assert captured["bypasses"] == [{"target": "https://t.example"}]


# ─── Crawler: save persists recon snapshot ───────────────────────────────────

def test_crawler_save_persists_recon_snapshot(tmp_path):
    """Smoke test: build_state is called with the crawler's stashed recon
    attrs, so after save→load the snapshot survives a round trip."""
    from core.crawler.smart_vuln_crawler2 import SmartCrawler

    crawler = SmartCrawler.__new__(SmartCrawler)
    # Minimum attributes _save_resume_state touches:
    crawler.target_url = "https://t.example"
    crawler.visited_urls = set()
    crawler.results = {"vulnerabilities": []}
    crawler.resume_save_every = 1
    crawler._resume_last_save_at = 0
    crawler.resume_output_path = str(tmp_path / "out.json")
    crawler._resume_recon_stack = {"layers": [{"name": "stashed"}]}
    crawler._resume_recon_bypasses = [{"target": "https://t.example"}]
    # cleanup() touches these — avoid noisy AttributeError on gc:
    crawler.learning_db = None
    crawler.scan_id = None

    # _drain_queue_to_list / _resume_scan_config / url_queue are touched by
    # the save path — stub them minimally.
    import queue as _q
    crawler.url_queue = _q.Queue()
    crawler._drain_queue_to_list = lambda: []
    crawler._resume_scan_config = lambda: {}

    SmartCrawler._save_resume_state(crawler, force=True)

    loaded = SessionStore.load(crawler.resume_output_path)
    assert loaded.recon_stack == {"layers": [{"name": "stashed"}]}
    assert loaded.recon_bypasses == [{"target": "https://t.example"}]
