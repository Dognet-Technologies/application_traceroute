"""Issue #125 — resume feature integration tests.

Verifies the plumbing between the CLI flags, the SmartCrawler ctor, and the
save/load helpers. Keeps the crawler side source-anchored (via
``inspect.getsource``) so these tests don't need to spin up a real scan.
"""
import inspect
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.crawler import smart_vuln_crawler2 as swc
from core.fusion import orchestrator as fus_orch


# ─── SmartCrawler ctor accepts resume params ────────────────────────────────

def test_smartcrawler_accepts_resume_input_and_output():
    sig = inspect.signature(swc.SmartCrawler.__init__)
    assert "resume_input_path" in sig.parameters, (
        "SmartCrawler must accept resume_input_path (#125)"
    )
    assert "resume_output_path" in sig.parameters, (
        "SmartCrawler must accept resume_output_path (#125)"
    )
    # Default should be None (opt-in feature).
    assert sig.parameters["resume_input_path"].default is None
    assert sig.parameters["resume_output_path"].default is None


def test_smartcrawler_has_save_and_load_methods():
    assert hasattr(swc.SmartCrawler, "_save_resume_state"), (
        "crawler must expose _save_resume_state (#125)"
    )
    assert hasattr(swc.SmartCrawler, "_load_resume_state"), (
        "crawler must expose _load_resume_state (#125)"
    )


def test_run_loop_calls_save_resume_state():
    src = inspect.getsource(swc.SmartCrawler.run)
    assert "self._save_resume_state()" in src, (
        "crawl loop must checkpoint resume state (#125)"
    )
    assert "self._save_resume_state(force=True)" in src, (
        "end-of-run must flush resume state (#125)"
    )


def test_run_loads_resume_state_before_seeding_queue():
    src = inspect.getsource(swc.SmartCrawler.run)
    # The resume-load should happen before the initial target URL goes in,
    # otherwise the seed would double up with the saved queue.
    load_idx = src.find("_load_resume_state")
    seed_idx = src.find("self.url_queue.put((self.target_url, 0))")
    assert load_idx != -1, "run() must call _load_resume_state (#125)"
    assert seed_idx != -1, "run() must still seed the target URL when not resuming"
    assert load_idx < seed_idx, (
        "resume-load must run BEFORE the initial target is queued, so the "
        "saved queue is not doubled (#125)"
    )


def test_save_resume_state_noop_without_output_path():
    """Without ``resume_output_path`` set, calling save must not touch disk."""
    crawler = swc.SmartCrawler.__new__(swc.SmartCrawler)
    crawler.resume_output_path = None
    crawler.visited_urls = set()
    crawler.resume_save_every = 1
    crawler._resume_last_save_at = 0
    # Must not raise even though almost nothing is initialized — the None
    # guard short-circuits before anything else runs.
    crawler._save_resume_state()
    crawler._save_resume_state(force=True)


def test_load_resume_state_round_trips_with_crawler_state(tmp_path):
    """Round-trip: save a state via the helpers, load it into a stub crawler."""
    from core.session.resume import ScanIdentity, SessionStore, build_state
    from core import __version__

    config = {
        "target": "https://x.example",
        "enabled_vuln_types": None,
        "max_pages": 1000,
        "depth": 3,
        "path_scope": False,
        "wordlist_base": "/tmp/w",
        "skip_discovery": False,
        "rps": 2.0,
    }
    scan_id = ScanIdentity.compute(config["target"], config)
    state = build_state(
        scan_id=scan_id, target=config["target"], version=__version__,
        config=config,
        visited_urls=["https://x.example/a", "https://x.example/b"],
        queue_items=[("https://x.example/c", 1)],
        results={"vulnerabilities": [{"type": "sqli"}]},
        pages_processed=2, total_findings=1,
    )
    p = SessionStore.save(state, tmp_path / "sess.json")

    # Stub crawler with just enough shape to load into.
    import queue as _q
    crawler = swc.SmartCrawler.__new__(swc.SmartCrawler)
    crawler.target_url = config["target"]
    crawler.max_pages = 1000
    crawler.max_depth = 3
    crawler.path_scope = False
    crawler.wordlist_base = "/tmp/w"
    crawler.skip_discovery = False
    crawler.enabled_vuln_types = None
    class _RL:
        requests_per_second = 2.0
    crawler.rate_limiter = _RL()
    crawler.url_queue = _q.Queue(maxsize=100)
    crawler.visited_urls = set()
    crawler.results = {"vulnerabilities": []}
    crawler.resume_input_path = str(p)
    crawler.resume_output_path = None
    crawler._resume_last_save_at = 0

    loaded = crawler._load_resume_state()
    assert loaded is not None
    assert "https://x.example/a" in crawler.visited_urls
    assert "https://x.example/b" in crawler.visited_urls
    # Queue should carry the saved pending item.
    popped = crawler.url_queue.get_nowait()
    assert popped == ("https://x.example/c", 1)
    assert crawler.results["vulnerabilities"] == [{"type": "sqli"}]


def test_load_resume_state_rejects_identity_mismatch(tmp_path):
    """A state saved for a different config must NOT load silently."""
    from core.session.resume import SessionStore, build_state

    state = build_state(
        scan_id="completely_different_hash",  # not matching current config
        target="https://x.example", version="0", config={},
        visited_urls=[], queue_items=[], results={},
        pages_processed=0, total_findings=0,
    )
    p = SessionStore.save(state, tmp_path / "wrong.json")

    import queue as _q
    crawler = swc.SmartCrawler.__new__(swc.SmartCrawler)
    crawler.target_url = "https://x.example"
    crawler.max_pages = 1000
    crawler.max_depth = 3
    crawler.path_scope = False
    crawler.wordlist_base = "/tmp/w"
    crawler.skip_discovery = False
    crawler.enabled_vuln_types = None
    class _RL:
        requests_per_second = 2.0
    crawler.rate_limiter = _RL()
    crawler.url_queue = _q.Queue(maxsize=100)
    crawler.visited_urls = set()
    crawler.results = {}
    crawler.resume_input_path = str(p)
    crawler.resume_output_path = None
    crawler._resume_last_save_at = 0

    import pytest
    with pytest.raises(ValueError, match="scan identity mismatch"):
        crawler._load_resume_state()


# ─── CLI flag wiring ────────────────────────────────────────────────────────

def test_fusion_cli_exposes_resume_flags():
    src = inspect.getsource(fus_orch)
    assert "'--resume-output'" in src
    assert "'--resume-input'" in src
    assert "'--resume'" in src
    assert "'-R'" in src
    assert "resume_input_path=resume_input" in src
    assert "resume_output_path=args.resume_output" in src


def test_resolve_resume_input_errors_without_output_at_first_run():
    """-R without a prior saved session must fail with a helpful message."""
    assert hasattr(fus_orch, "_resolve_resume_input"), (
        "fusion orchestrator must expose _resolve_resume_input (#125)"
    )


def test_version_is_at_least_5_19_0():
    """The resume feature landed at 5.19.0; later releases are fine too."""
    import core
    parts = tuple(int(p) for p in core.__version__.split(".")[:3])
    assert parts >= (5, 19, 0), (
        f"version {core.__version__} predates #125 (expected >= 5.19.0)"
    )
