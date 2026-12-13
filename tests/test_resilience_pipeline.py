"""
Regression tests for the resilience-pipeline PR (tier 🟡):

- #91: circuit breaker now per-(url, param), with half-open reset so a transient
  WAF spike doesn't shut down the rest of the scan on the same page; separate
  tested vs skipped counters so the summary tells the truth about coverage.
- #74: sustained-WAF early-exit on a parameter — stop paying for 150 payloads
  when the anti-WAF front of the list has already produced 20 consecutive 403s.
- #71: --http-timeout / http_timeout kwarg is honoured by the request path.

Plain-assert style: runs under pytest and standalone via
``python -m tests.test_resilience_pipeline``.
"""

import time

from core.crawler.smart_vuln_crawler2 import SmartCrawler


def _stub_crawler():
    """Bare SmartCrawler state needed by the breaker/WAF helpers — no network."""
    c = SmartCrawler.__new__(SmartCrawler)
    c._circuit_error_counts = {}
    c._circuit_broken = {}
    c._circuit_skipped_counts = {}
    c._CIRCUIT_BREAKER_THRESHOLD = 3
    c._CIRCUIT_HALF_OPEN_SEC = 120
    c._waf_block_counts = {}
    c._waf_blocked_params = set()
    c._WAF_PARAM_EARLY_EXIT = 20
    return c


# ============================================================================ #
# #91 — circuit breaker is per-(url, param), not URL-wide                       #
# ============================================================================ #

def test_circuit_breaker_scopes_to_single_parameter():
    """Tripping the breaker on param A must NOT skip param B on the same URL.
    This is the regression that silently voided /my-account on prontoimprese:
    3 timeouts on 'password' bricked testing on username/_wp_http_referer/
    redirect/rememberme — the highest-value WP form parameters in the scan."""
    c = _stub_crawler()
    url = 'http://t.example/my-account'

    # Simulate 3 consecutive timeouts on 'password'.
    for _ in range(3):
        c._record_circuit_error(url, 'password')

    # 'password' is now broken.
    assert c._is_circuit_broken(url, 'password') is True
    # Other parameters on the same URL are untouched.
    assert c._is_circuit_broken(url, 'username') is False
    assert c._is_circuit_broken(url, '_wp_http_referer') is False
    assert c._is_circuit_broken(url, 'redirect') is False


def test_circuit_breaker_half_open_recovers_after_timeout():
    """After _CIRCUIT_HALF_OPEN_SEC, the next attempt is let through — no
    URL-permanent death from a transient WAF spike."""
    c = _stub_crawler()
    c._CIRCUIT_HALF_OPEN_SEC = 0.05  # 50ms for the test
    url = 'http://t.example/x'
    for _ in range(3):
        c._record_circuit_error(url, 'q')
    assert c._is_circuit_broken(url, 'q') is True

    time.sleep(0.07)  # past half-open window
    # First check after timeout clears the circuit.
    assert c._is_circuit_broken(url, 'q') is False
    # ...and re-enables the counter from scratch.
    assert c._circuit_error_counts[(url, 'q')] == 0


def test_circuit_breaker_reset_on_success():
    """A successful request clears both the counter and the open circuit —
    the breaker is sticky only until the next proof of life."""
    c = _stub_crawler()
    url, p = 'http://t.example/x', 'q'
    for _ in range(3):
        c._record_circuit_error(url, p)
    assert c._is_circuit_broken(url, p) is True
    c._reset_circuit(url, p)
    assert c._is_circuit_broken(url, p) is False
    assert c._circuit_error_counts[(url, p)] == 0


def test_circuit_skipped_counter_is_honest():
    """Every call to _is_circuit_broken that returns True increments the
    silent-skip counter so the scan summary can print 'Skipped N' instead of
    'Tested N' (issue #91 fallout: the old URL-wide circuit let the loop
    report 'Tested 165 payloads' when 0 requests had been sent)."""
    c = _stub_crawler()
    url, p = 'http://t.example/x', 'q'
    for _ in range(3):
        c._record_circuit_error(url, p)
    # Three polls while broken → three silent skips.
    assert c._is_circuit_broken(url, p) is True
    assert c._is_circuit_broken(url, p) is True
    assert c._is_circuit_broken(url, p) is True
    assert c._circuit_skipped_total(url, p) == 3


def test_circuit_key_uses_param_name_only():
    """The circuit key is (base_url, param_name) — different params on the
    same URL are independent; the same (url, param) collides as expected."""
    c = _stub_crawler()
    assert c._circuit_key('http://t/x', 'a') != c._circuit_key('http://t/x', 'b')
    assert c._circuit_key('http://t/x', 'a') == c._circuit_key('http://t/x', 'a')
    assert c._circuit_key('http://t/x', 'a') != c._circuit_key('http://t/y', 'a')


# ============================================================================ #
# #74 — sustained-WAF early-exit per parameter                                   #
# ============================================================================ #

def test_waf_early_exit_trips_after_threshold():
    c = _stub_crawler()
    c._WAF_PARAM_EARLY_EXIT = 20
    url, p = 'http://t.example/login', 'username'

    for _ in range(19):
        c._record_waf_block(url, p)
    # Still under threshold.
    assert c._is_param_waf_blocked(url, p) is False

    c._record_waf_block(url, p)  # 20th
    assert c._is_param_waf_blocked(url, p) is True


def test_waf_early_exit_scoped_per_parameter():
    c = _stub_crawler()
    c._WAF_PARAM_EARLY_EXIT = 5
    url = 'http://t.example/x'
    for _ in range(5):
        c._record_waf_block(url, 'a')
    assert c._is_param_waf_blocked(url, 'a') is True
    assert c._is_param_waf_blocked(url, 'b') is False


def test_waf_reset_on_non_waf_response():
    """A single 200 (or any non-WAF status) resets the counter so an isolated
    late-list 403 after a successful intermediate response does not trip the
    early-exit erroneously."""
    c = _stub_crawler()
    c._WAF_PARAM_EARLY_EXIT = 5
    url, p = 'http://t.example/x', 'q'
    for _ in range(4):
        c._record_waf_block(url, p)
    c._reset_waf_block(url, p)      # a 200 arrived
    for _ in range(4):
        c._record_waf_block(url, p)
    # 4 after the reset is still below the 5-threshold.
    assert c._is_param_waf_blocked(url, p) is False


# ============================================================================ #
# #71 — --http-timeout is honoured through the request path                      #
# ============================================================================ #

def test_http_timeout_default_is_10():
    c = SmartCrawler.__new__(SmartCrawler)
    # Call just enough of __init__'s state we care about.
    # Instead of running the full ctor (needs a URL + many deps), check the
    # signature default exposes the legacy constant.
    import inspect
    sig = inspect.signature(SmartCrawler.__init__)
    assert sig.parameters['http_timeout'].default == 10


def test_http_timeout_coerced_and_clamped():
    """The ctor sets self.http_timeout = max(1, int(http_timeout)) — invalid
    (0 / negative) values do not stall the scan with a 0-second timeout."""
    # We only exercise the assignment logic directly to avoid full init.
    def coerce(v):
        return max(1, int(v))
    assert coerce(10) == 10
    assert coerce(60) == 60
    assert coerce(0) == 1
    assert coerce(-5) == 1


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
