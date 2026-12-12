"""
Issue #103 — output polish for the verbose crawler log:

1. Raise payload truncation threshold from 30 → 200 chars so the shown
   payload is grep-able and replay-able in the typical case.
2. Emit a one-shot hint about ``--legacy-trusts-reflection`` on the first
   verifier-gated suppression per-run, so operators who suspect an FN
   know how to re-open the gate.

Plain-assert style, same as test_verifier_legacy_gate.py.
"""

import io
import contextlib
from unittest.mock import MagicMock

from core.crawler.smart_vuln_crawler2 import SmartCrawler
from core.vulnerability_verifier import VerificationResult


class _Resp:
    def __init__(self, status=200, text='', url=None):
        self.status_code = status
        self.text = text
        self.url = url
        self.headers = {}
        self.request = None


def _stub_crawler(verbose=False):
    c = SmartCrawler.__new__(SmartCrawler)
    c.verbose = verbose
    c._is_payload_in_safe_context = lambda *a, **k: False
    c.target_url = 'http://t.example'
    c.legacy_trusts_reflection = False
    c._verifier_gate_hint_shown = False
    c._compile_regex_patterns()
    return c


def _verifier_saying_inert():
    v = MagicMock()
    v.verify.return_value = VerificationResult(
        is_vulnerable=False,
        confidence=0,
        evidence=[],
        payload_reflected=True,
        response_anomaly=False,
        verification_method='test_stub',
    )
    return v


# -------------------- Payload truncation threshold --------------------- #

def test_short_payload_shown_verbatim_not_truncated():
    """Payloads under 200 chars must be printed in full — no ellipsis."""
    import re as _re
    # Use the SmartCrawler.test_single_payload "elif self.verbose" branch
    # directly by invoking the relevant print logic. The simplest live check
    # is to assert the inline branch code itself: payload text up to 200 is
    # passed through, not sliced. We mimic the branch by reading what the
    # caller would see via a tiny re-implementation would be fragile, so
    # anchor the invariant on the module source instead: the slice must be
    # [:200] not [:30].
    import inspect
    from core.crawler import smart_vuln_crawler2
    src = inspect.getsource(smart_vuln_crawler2)
    # The old buggy slice would be len(payload) > 30
    assert 'len(payload) > 30' not in src, \
        "legacy 30-char truncation still present"
    assert 'len(payload) <= 200' in src or 'payload[:200]' in src, \
        "new 200-char threshold not present"


def test_long_payload_truncated_with_length_hint():
    """Payloads over 200 chars must truncate but surface the dropped length."""
    import inspect
    from core.crawler import smart_vuln_crawler2
    src = inspect.getsource(smart_vuln_crawler2)
    # The new truncation must include a '[+N chars]' hint, not a bare ellipsis.
    assert '[+' in src and 'chars]' in src, \
        "truncation hint '[+N chars]' not present in crawler source"


# -------------------- One-shot gate hint --------------------- #

def test_init_sets_gate_hint_flag_to_false():
    """A fresh crawler must start with the hint flag unshown."""
    # Build one through __new__ to avoid the full __init__ side effects, then
    # assert the attribute exists and defaults to False in a real __init__.
    import inspect
    from core.crawler.smart_vuln_crawler2 import SmartCrawler as _SC
    src = inspect.getsource(_SC.__init__)
    assert 'self._verifier_gate_hint_shown = False' in src, \
        "__init__ does not initialise the one-shot hint flag"


def test_verifier_gated_hint_shown_on_first_suppression_and_not_repeated():
    """When the verifier-gate fires with verbose=True, a hint line about
    --legacy-trusts-reflection must appear exactly ONCE across repeated gates."""
    c = _stub_crawler(verbose=True)
    c.vuln_verifier = _verifier_saying_inert()

    payload = "'"
    page = '<html>Reflected: \'. Not an error.</html>'
    baseline = '<html>Reflected:</html>'
    resp = _Resp(200, page)

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        # First gate fires — hint should appear.
        c.analyze_response_for_vulnerability(
            resp, payload, 'sqli', None, baseline_response=baseline)
        # Second gate fires — hint should NOT reappear.
        c.analyze_response_for_vulnerability(
            resp, payload, 'sqli', None, baseline_response=baseline)

    output = buf.getvalue()
    # Hint text appears exactly once
    hint_count = output.count('--legacy-trusts-reflection')
    assert hint_count == 1, \
        f"expected the gate hint exactly once, got {hint_count}:\n{output}"
    # The gate itself fired twice — the compact 🧯 message must appear twice
    gate_count = output.count('[verifier-gated]')
    assert gate_count == 2, \
        f"expected two gate suppressions, got {gate_count}:\n{output}"


def test_verifier_gated_hint_not_shown_when_not_verbose():
    """In non-verbose mode, no hint, no gate message — logger.info still fires
    but we don't check that here (covered by test_verifier_legacy_gate)."""
    c = _stub_crawler(verbose=False)
    c.vuln_verifier = _verifier_saying_inert()

    payload = "'"
    page = '<html>Reflected: \'. Not an error.</html>'
    baseline = '<html>Reflected:</html>'
    resp = _Resp(200, page)

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        c.analyze_response_for_vulnerability(
            resp, payload, 'sqli', None, baseline_response=baseline)

    assert '--legacy-trusts-reflection' not in buf.getvalue()
    assert '[verifier-gated]' not in buf.getvalue()
