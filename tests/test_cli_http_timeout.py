"""
Issue #71 — expose `--http-timeout` on the CLI (the ctor param was
already there, only the CLI flag was missing). Sibling: `--legacy-
trusts-reflection` is also wired to the CLI so the verifier-gated
hint message points at a real flag.
"""

import inspect
from core.crawler.smart_vuln_crawler2 import SmartCrawler
from core.crawler import smart_vuln_crawler2 as mod


def test_crawler_accepts_http_timeout_kwarg():
    """Smoke test: the constructor still accepts the kwarg (unchanged)."""
    c = SmartCrawler('http://t', http_timeout=45)
    assert c.http_timeout == 45


def test_cli_declares_http_timeout_flag():
    src = inspect.getsource(mod)
    assert "'--http-timeout'" in src, \
        "CLI does not declare --http-timeout flag"
    assert "default=10" in src, \
        "--http-timeout default (10s) should preserve legacy behaviour"


def test_cli_declares_legacy_trusts_reflection_flag():
    """The flag the verifier-gated hint points at must actually exist on
    the CLI (previously only an ctor param)."""
    src = inspect.getsource(mod)
    assert "'--legacy-trusts-reflection'" in src, \
        "CLI does not declare --legacy-trusts-reflection"
    assert "action='store_true'" in src


def test_cli_wires_http_timeout_to_constructor():
    """args.http_timeout must be passed to SmartCrawler()."""
    src = inspect.getsource(mod)
    # Look for the kwarg in the SmartCrawler(...) call
    assert 'http_timeout=args.http_timeout' in src, \
        "CLI does not forward --http-timeout to the crawler"


def test_cli_wires_legacy_trusts_reflection_to_constructor():
    src = inspect.getsource(mod)
    assert "legacy_trusts_reflection=getattr(args, 'legacy_trusts_reflection'" in src \
        or 'legacy_trusts_reflection=args.legacy_trusts_reflection' in src, \
        "CLI does not forward --legacy-trusts-reflection to the crawler"
