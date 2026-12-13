"""
Issue #75 — single Ctrl+C must skip the current test promptly.

Pre-fix: `_skip_current_test` was only checked at batch boundaries and at
the entry of each `vuln_type` test. Inside a parallel batch of 5
payloads × up to 5s read-timeout each, pressing Ctrl+C after payload 2
still paid for payloads 3–5. The timing SQLi / boolean SQLi / timing RCE
loops were similarly oblivious — a 7-payload RCE pass with 5s sleeps
burned up to 70s before honouring the skip.

Fix layers (all gated on `getattr(self, '_skip_current_test', False)`):
1. `_run_payload_batch._one`: check twice — before rate-limit wait AND
   after (the wait itself can sleep for seconds on low rps).
2. `test_single_payload`: fast exit at the top, before building URLs or
   issuing any request. Covers the sequential bypass-retry path too.
3. `_test_timing_sqli`, `_test_boolean_sqli`, `_test_timing_rce`:
   per-payload (or per-pair) check in the loop body.

Source-anchored tests — the real assertion is operator feel on a live
scan, but these lock the invariants in place.
"""

import inspect

from core.crawler.smart_vuln_crawler2 import SmartCrawler


def test_run_payload_batch_worker_honors_skip_before_request():
    """Worker checks the skip flag at the very top AND again after the
    rate-limiter sleep (which can block for seconds on low rps)."""
    src = inspect.getsource(SmartCrawler._run_payload_batch)
    # Two check sites in _one — one before wait(), one after
    assert src.count("getattr(self, '_skip_current_test', False)") >= 2, \
        "_one() must check the skip flag twice (pre-wait and post-wait)"


def test_test_single_payload_early_exit_on_skip():
    """Single-payload entry must bail before building URLs / issuing req."""
    src = inspect.getsource(SmartCrawler.test_single_payload)
    assert "if getattr(self, '_skip_current_test', False):" in src, \
        "test_single_payload does not short-circuit on the skip flag"
    # The check should be inside the try block at the top, BEFORE the URL
    # build and the circuit-breaker check.
    assert src.index("if getattr(self, '_skip_current_test', False):") < \
           src.index("base_url = endpoint['url']")


def test_timing_sqli_honors_skip_per_payload():
    """Each payload iteration checks the skip flag — the loop has up to 5
    payloads with long sleeps, a single-shot entry check is not enough."""
    src = inspect.getsource(SmartCrawler._test_timing_sqli)
    assert "getattr(self, '_skip_current_test', False)" in src, \
        "_test_timing_sqli does not honour the skip flag in the loop"


def test_boolean_sqli_honors_skip_per_pair():
    """5 TRUE/FALSE pairs — each iteration is 2 requests. Check per pair."""
    src = inspect.getsource(SmartCrawler._test_boolean_sqli)
    assert "getattr(self, '_skip_current_test', False)" in src, \
        "_test_boolean_sqli does not honour the skip flag in the loop"


def test_timing_rce_honors_skip_per_payload():
    """7 payloads × 5s sleep = up to 70s. Per-payload check is required."""
    src = inspect.getsource(SmartCrawler._test_timing_rce)
    assert "getattr(self, '_skip_current_test', False)" in src, \
        "_test_timing_rce does not honour the skip flag in the loop"
