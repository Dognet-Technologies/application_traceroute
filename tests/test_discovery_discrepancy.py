"""
Regression tests for the two residual TODOs addressed after the crawler FP work:

TODO #1 — Endpoint discovery was effectively serial: the shared RateLimiter
(3 req/s) governs total throughput regardless of worker count, so 1000 HEAD
existence probes took ~6 min. Discovery now runs on its own faster limiter that
stays WAF-aware: a server rate-limit/overload signal (429/503) halves the
discovery rate toward a floor, while a 403 is a *finding*, not a throttle
signal, and must not slow discovery down.

TODO #2 — Path-normalisation discrepancy noise: the test logged every response
whose status was not in {400,401,403,404,429} as a (LOW) discrepancy, so plain
301/302 canonicalisation redirects and 405/406/501/5xx rejections were spammed
as findings. Only a 2xx that actually serves (non-homepage) content is a real
bypass; redirects and rejections mean the access control held.

Plain-assert based: runs under pytest (CI) and standalone via
``python -m tests.test_discovery_discrepancy``.
"""

from core.crawler.smart_vuln_crawler2 import SmartCrawler
from core.traceroute.application_traceroute_v4 import DiscrepancyTester


# ---- TODO #1: discovery rate stays fast but WAF-aware -------------------------

_rate = SmartCrawler._next_discovery_rate


def test_server_rate_limit_halves_discovery_rate():
    # 429 Too Many Requests and 503 Service Unavailable are real "slow down"
    # signals from the target → halve the discovery rate.
    assert _rate(10, 429, floor=2) == 5
    assert _rate(10, 503, floor=2) == 5


def test_halving_respects_floor():
    # Never throttle below the floor, no matter how many blocks arrive.
    assert _rate(3, 429, floor=2) == 2   # max(2, 1.5) -> 2
    assert _rate(2, 503, floor=2) == 2   # already at floor
    assert _rate(2, 429, floor=2) == 2


def test_forbidden_status_does_not_throttle_discovery():
    # 403 on a path is an interesting DISCOVERY RESULT, not a throttle signal:
    # the server answered promptly, it just guards that path. Slowing down here
    # was pure waste — discovery must keep its speed.
    assert _rate(10, 403, floor=2) == 10
    assert _rate(10, 401, floor=2) == 10


def test_ok_and_notfound_do_not_throttle_discovery():
    assert _rate(10, 200, floor=2) == 10
    assert _rate(10, 404, floor=2) == 10
    assert _rate(10, 301, floor=2) == 10


# ---- TODO #1b: discovery aborts early against a tarpitting target ------------

_abort = SmartCrawler._discovery_should_abort


def test_no_abort_before_minimum_sample():
    # Even if the first few probes all time out, do not give up prematurely —
    # a couple of slow paths are not proof the whole target is stonewalling.
    assert _abort(10, 10, min_sample=30, max_ratio=0.6) is False
    assert _abort(0, 0, min_sample=30, max_ratio=0.6) is False  # no div-by-zero


def test_abort_when_most_probes_time_out():
    # Past the sample size, a high timeout ratio means the target is tarpitting
    # (as vulnbank.org did) — stop hammering it.
    assert _abort(30, 18, min_sample=30, max_ratio=0.6) is True   # 0.60
    assert _abort(50, 50, min_sample=30, max_ratio=0.6) is True   # dead target


def test_no_abort_on_healthy_target():
    assert _abort(100, 5, min_sample=30, max_ratio=0.6) is False
    assert _abort(30, 17, min_sample=30, max_ratio=0.6) is False  # 0.567 < 0.6


# ---- TODO #2: path-normalisation discrepancy classification ------------------

_classify = DiscrepancyTester._classify_path_variant


def test_2xx_is_a_candidate_bypass():
    for code in (200, 201, 202, 204):
        assert _classify(code) == 'bypass', code


def test_redirects_are_control_held_not_discrepancies():
    # A 301/302 to the canonical path (trailing slash, case) is normal server
    # behaviour and never serves the forbidden resource (allow_redirects=False).
    for code in (301, 302, 303, 307, 308):
        assert _classify(code) == 'control_held', code


def test_rejection_and_error_codes_are_control_held():
    # 406/405/501 and friends mean the variant was rejected or unimplemented —
    # the control held, so they are noise, not discrepancies. These are exactly
    # the codes that used to spam the discrepancy list.
    for code in (400, 401, 403, 404, 405, 406, 429, 500, 501, 502, 503, 504):
        assert _classify(code) == 'control_held', code


def test_genuinely_unexpected_code_is_anomaly():
    # A truly weird code is still surfaced (not silently dropped) but is not a
    # confirmed bypass.
    assert _classify(418) == 'anomaly'
    assert _classify(999) == 'anomaly'


if __name__ == "__main__":
    import traceback

    passed = failed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                passed += 1
                print(f"  PASS {name}")
            except Exception:
                failed += 1
                print(f"  FAIL {name}")
                traceback.print_exc()
    print(f"\n{passed} passed, {failed} failed")
    raise SystemExit(1 if failed else 0)
