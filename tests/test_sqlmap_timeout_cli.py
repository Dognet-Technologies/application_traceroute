"""Issue #124: --sqlmap-timeout CLI flag wired end-to-end.

Checks:
1. SmartCrawler.__init__ stores `sqlmap_timeout` with a floor of 30s.
2. `_confirm_sqli_with_sqlmap` passes `self.sqlmap_timeout` into SqlmapWrapper
   (NOT the previous hardcoded 120).
3. Both CLI entry points (crawler + fusion orchestrator) expose the flag and
   default to 300s.
"""
import inspect
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.crawler import smart_vuln_crawler2 as swc
from core.fusion import orchestrator as fus_orch


def test_smartcrawler_accepts_sqlmap_timeout_with_default_300():
    sig = inspect.signature(swc.SmartCrawler.__init__)
    assert "sqlmap_timeout" in sig.parameters, (
        "SmartCrawler.__init__ must accept sqlmap_timeout (#124)"
    )
    assert sig.parameters["sqlmap_timeout"].default == 300, (
        "default sqlmap_timeout must be 300s (bumped from 120, #124)"
    )


def test_smartcrawler_sqlmap_timeout_floor_is_30s():
    src = inspect.getsource(swc.SmartCrawler.__init__)
    # Floor enforced via max(30, int(...))
    assert "max(30, int(sqlmap_timeout))" in src, (
        "sqlmap_timeout must have a 30s floor to avoid near-useless runs"
    )


def test_confirm_sqli_uses_instance_sqlmap_timeout_not_hardcoded_120():
    src = inspect.getsource(swc.SmartCrawler._confirm_sqli_with_sqlmap)
    assert "timeout=self.sqlmap_timeout" in src, (
        "sqlmap wrapper must receive self.sqlmap_timeout, not the old 120"
    )
    assert "timeout=120" not in src, (
        "hardcoded 120s must be gone (#124)"
    )


def test_crawler_cli_exposes_sqlmap_timeout_flag():
    src = inspect.getsource(swc)
    assert "'--sqlmap-timeout'" in src, (
        "crawler CLI must expose --sqlmap-timeout (#124)"
    )
    # Default surfaces in argparse section
    assert "default=300" in src and "sqlmap" in src.lower()


def test_fusion_cli_exposes_sqlmap_timeout_flag_and_passes_it():
    src = inspect.getsource(fus_orch)
    assert "'--sqlmap-timeout'" in src, (
        "fusion orchestrator CLI must expose --sqlmap-timeout (#124)"
    )
    assert "sqlmap_timeout=args.sqlmap_timeout" in src, (
        "fusion orchestrator must plumb --sqlmap-timeout into the crawler"
    )


def test_version_is_at_least_5_18_25():
    """The #124 fix landed at 5.18.25; later releases are fine too."""
    import core
    parts = tuple(int(p) for p in core.__version__.split(".")[:3])
    assert parts >= (5, 18, 25), (
        f"version {core.__version__} predates the #124 fix (expected >= 5.18.25)"
    )
