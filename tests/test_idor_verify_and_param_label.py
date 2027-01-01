"""Operator-facing fixes on the Vuln box:

A) Parameter row renders ``path segment #N = <value>`` for path-segment params
   instead of leaking the internal ``path_id_N`` dedup label.
B) IDOR Verify hint is a 3-way comparison (baseline / swap / invalid-id guard
   rail), not a single ``curl -v`` — a bare GET doesn't prove IDOR."""
import io
import sys
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.crawler.smart_vuln_crawler2 import VulnerabilityLogger, SmartCrawler


# ─── _extract_path_segment ───────────────────────────────────────────────────

def test_extract_path_segment_basic():
    v = VulnerabilityLogger._extract_path_segment(
        "https://www.vidaxl.it/g/499844/sport-e-attivita-invernali", 0)
    assert v == "g"
    v = VulnerabilityLogger._extract_path_segment(
        "https://www.vidaxl.it/g/499844/sport-e-attivita-invernali", 1)
    assert v == "499844"
    v = VulnerabilityLogger._extract_path_segment(
        "https://www.vidaxl.it/g/499844/sport-e-attivita-invernali", 2)
    assert v == "sport-e-attivita-invernali"


def test_extract_path_segment_stale_index_returns_none():
    assert VulnerabilityLogger._extract_path_segment(
        "https://x/a/b", 99) is None
    assert VulnerabilityLogger._extract_path_segment("https://x/", 0) is None


def test_extract_path_segment_skips_empty_segments():
    """Leading/trailing/double slashes must not count — same semantics as the
    path_id_N labeler so the displayed value matches the one used for injection."""
    v = VulnerabilityLogger._extract_path_segment("https://x//a//b//", 0)
    assert v == "a"
    v = VulnerabilityLogger._extract_path_segment("https://x//a//b//", 1)
    assert v == "b"


# ─── IDOR verify hint ────────────────────────────────────────────────────────

def test_idor_verify_path_emits_three_way_diff():
    hint = VulnerabilityLogger.generate_verification_hint(
        "IDOR",
        "https://www.vidaxl.it/g/499844/sport-e-attivita-invernali",
        "path_id_1",
        method="GET",
        payload="1",
        param_location="path",
        path_index=1,
    )
    # All three URLs must appear, each with its own id:
    assert "/g/499844/sport-e-attivita-invernali" in hint, "baseline URL missing"
    assert "/g/1/sport-e-attivita-invernali" in hint, "swap URL missing"
    assert "/g/999999999/sport-e-attivita-invernali" in hint, "guard-rail URL missing"
    # And the shell loop that compares size+status:
    assert "for u in" in hint and "curl -so /dev/null" in hint
    assert "%{size_download}" in hint and "%{http_code}" in hint
    # Not a bare single ``curl -v`` anymore:
    assert not hint.strip().startswith("curl -v "), \
        "IDOR verify must not be a single curl"


def test_idor_verify_query_param_emits_three_way_diff():
    hint = VulnerabilityLogger.generate_verification_hint(
        "IDOR",
        "https://api.example.com/profile",
        "user_id",
        method="GET",
        payload="1",
        # No param_location → treated as query param.
    )
    assert "?user_id=1" in hint, "swap value not appended as query"
    assert "?user_id=999999999" in hint, "guard-rail value not appended as query"
    # baseline URL (no query param) is present in the loop too:
    assert "'https://api.example.com/profile'" in hint


def test_idor_verify_query_preserves_existing_query_string():
    hint = VulnerabilityLogger.generate_verification_hint(
        "IDOR",
        "https://api.example.com/profile?session=abc",
        "user_id",
        payload="42",
    )
    assert "?session=abc&user_id=42" in hint
    assert "?session=abc&user_id=999999999" in hint


def test_idor_verify_stale_path_index_falls_back_to_query_shape():
    """A stale path_index must not blow up — fall back to query-style
    comparison, keeping the operator hint useful."""
    hint = VulnerabilityLogger.generate_verification_hint(
        "IDOR",
        "https://x/a/b",
        "user_id",
        payload="1",
        param_location="path",
        path_index=99,
    )
    # Without a path marker, the function computes `is_path = False`
    # (path_marked None) → branch to query shape.
    assert "/a/b?user_id=1" in hint or "?user_id=1" in hint


# ─── Parameter row rendering ─────────────────────────────────────────────────

def _make_crawler_stub():
    """Build a minimal crawler that can call _print_vuln_box without running
    __init__ (too much wiring). _print_vuln_box only reaches self.verbose and
    self.vuln_logger.compute_effective_findings."""
    crawler = SmartCrawler.__new__(SmartCrawler)
    crawler.verbose = True
    crawler.debug = False

    class _Logger:
        @staticmethod
        def compute_effective_findings(*args, **kwargs):
            # (eff_sev, eff_cvss, eff_conf, verification_status, fp_indicators)
            return ("HIGH", 7.0, 80, "confirmed", [])

        @staticmethod
        def get_output_dir():
            return "/tmp/ignored"
    crawler.vuln_logger = _Logger()
    return crawler


def _run_box(crawler, **overrides):
    kwargs = dict(
        vuln_type="idor",
        endpoint_url="https://www.vidaxl.it/g/499844/sport-e-attivita-invernali",
        param_name="path_id_1",
        method="GET",
        payload="1",
        status_code=200,
        content_len=806226,
        confidence=80,
        param_location="path",
        path_index=1,
    )
    kwargs.update(overrides)
    buf = io.StringIO()
    with patch("sys.stdout", buf):
        SmartCrawler._print_vuln_box(crawler, **kwargs)
    return buf.getvalue()


def test_param_row_renders_segment_value_for_path_idor():
    out = _run_box(_make_crawler_stub())
    assert "path segment #1 = 499844 (GET)" in out, \
        f"Parameter row still leaks synthetic label; got:\n{out}"
    # The synthetic label must no longer appear on the Parameter row.
    for line in out.splitlines():
        if line.lstrip().startswith("│ Parameter:"):
            assert "path_id_1" not in line, \
                f"synthetic label leaked in Parameter row: {line!r}"


def test_param_row_legacy_query_param_unchanged():
    """Non-path params must keep the existing ``<name> (<method>)`` shape —
    no regression on the common case."""
    crawler = _make_crawler_stub()
    out = _run_box(
        crawler,
        endpoint_url="https://api.example.com/profile",
        param_name="user_id",
        param_location="query",
        path_index=None,
    )
    assert "│ Parameter:  user_id (GET)" in out


def test_param_row_stale_path_index_falls_back_to_param_name():
    """Defensive: if the index is stale, keep rendering the label instead of
    printing ``None`` or crashing."""
    crawler = _make_crawler_stub()
    out = _run_box(crawler, path_index=99)
    assert "│ Parameter:  path_id_1 (GET)" in out
