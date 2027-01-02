"""Tests for path-aware verification-hint generation.

Before this PR, ``VulnerabilityLogger.generate_verification_hint`` was
location-unaware and emitted a query-string template for every finding,
including findings on synthetic ``path_id_N`` / ``path_uuid_N`` /
``path_b64_N`` / ``path_token_N`` params that represent a URL *path
segment*, not a query key. A triager copy-pasting the hint ended up
running sqlmap against a parameter the backend never reads.

After this PR:
 * SQLI/RCE on path-segment params: sqlmap/commix invocation with the
   path-segment injection marker ``*`` placed at the right segment.
 * XSS/SSTI/LFI on path-segment params: a curl one-liner with the
   payload embedded in the path segment.
 * Query-parameter findings are unchanged (no regression).
 * A stale ``path_index`` falls back to the legacy query template
   rather than producing a garbage URL.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "security-testing-suite"))

from core.crawler.smart_vuln_crawler2 import VulnerabilityLogger  # noqa: E402


# ---------------------------------------------------------------------------
# Path-aware behavior (the bug being fixed)
# ---------------------------------------------------------------------------


def test_sqli_path_segment_uses_sqlmap_star_marker_at_correct_index():
    hint = VulnerabilityLogger.generate_verification_hint(
        "sqli",
        "https://www.vidaxl.it/g/500064/moduli-sezioni-per-divano",
        "path_id_1",
        method="GET",
        payload="1' AND SLEEP(5)-- -",
        param_location="path",
        path_index=1,
    )
    assert "sqlmap -u" in hint
    # sqlmap ``*`` marker replaces the target segment — the injection
    # position. It sits at index 1, i.e. where ``500064`` was.
    assert "/g/*/moduli-sezioni-per-divano" in hint
    assert "?path_id_1=" not in hint
    assert "-p path_id_1" not in hint


def test_sqli_path_segment_index_zero_marks_first_segment():
    hint = VulnerabilityLogger.generate_verification_hint(
        "sqli",
        "https://api.example.com/users/42/profile",
        "path_id_0",
        param_location="path",
        path_index=0,
    )
    # index 0 replaces the first non-empty segment (``users``)
    assert "/*/42/profile" in hint
    assert "?path_id_0=" not in hint


def test_rce_path_segment_uses_commix_star_marker():
    hint = VulnerabilityLogger.generate_verification_hint(
        "rce",
        "https://target/api/ping/127.0.0.1/status",
        "path_id_2",
        payload="; sleep 5",
        param_location="path",
        path_index=2,
    )
    assert hint.startswith("commix -u")
    # index 2 = third non-empty segment: ['api','ping','127.0.0.1','status']
    assert "/api/ping/*/status" in hint
    assert "?path_id_2=" not in hint


def test_xss_path_segment_embeds_payload_in_path():
    hint = VulnerabilityLogger.generate_verification_hint(
        "xss",
        "https://target/p/100/item",
        "path_id_1",
        param_location="path",
        path_index=1,
    )
    # dalfox is query-oriented; we fall back to a curl probe that embeds
    # the payload in the path segment itself.
    assert hint.startswith("curl -s")
    assert "/p/" in hint and "/item" in hint
    assert "onload=alert" in hint  # payload embedded, URL-quoted
    assert "?path_id_1=" not in hint


def test_lfi_path_segment_embeds_traversal_in_path():
    hint = VulnerabilityLogger.generate_verification_hint(
        "lfi",
        "https://target/view/file/raw",
        "path_id_1",
        param_location="path",
        path_index=1,
    )
    assert hint.startswith("curl -s")
    # URL-quoted traversal payload in path, not appended as query.
    assert "..%2F..%2F..%2Fetc%2Fpasswd" in hint
    assert "?path_id_1=" not in hint


def test_ssti_path_segment_embeds_probe_in_path():
    hint = VulnerabilityLogger.generate_verification_hint(
        "ssti",
        "https://target/render/welcome/page",
        "path_id_1",
        param_location="path",
        path_index=1,
    )
    assert hint.startswith("curl -s")
    assert "%7B%7B7%2A7%7D%7D" in hint  # {{7*7}} URL-quoted
    assert "?path_id_1=" not in hint


# ---------------------------------------------------------------------------
# Regression guards: query-parameter findings stay identical
# ---------------------------------------------------------------------------


def test_sqli_query_param_unchanged_by_new_kwargs():
    baseline = VulnerabilityLogger.generate_verification_hint(
        "sqli", "https://target/item", "id", "GET", "1' OR 1=1--"
    )
    with_kwargs = VulnerabilityLogger.generate_verification_hint(
        "sqli", "https://target/item", "id", "GET", "1' OR 1=1--",
        param_location="query", path_index=None,
    )
    assert baseline == with_kwargs
    assert "?id=test" in baseline
    assert "-p id" in baseline


def test_sqli_post_param_unchanged():
    hint = VulnerabilityLogger.generate_verification_hint(
        "sqli", "https://target/login", "username", "POST", "admin'--",
        param_location="body", path_index=None,
    )
    assert "--data='username=test'" in hint
    assert "?username=" not in hint


def test_path_location_without_path_index_falls_back_to_query_template():
    hint = VulnerabilityLogger.generate_verification_hint(
        "sqli", "https://target/item", "id", "GET", "1'",
        param_location="path", path_index=None,
    )
    assert "?id=test" in hint
    assert "*" not in hint


# ---------------------------------------------------------------------------
# Stale / invalid path_index: safe fallback, no garbage URL
# ---------------------------------------------------------------------------


def test_stale_path_index_out_of_range_returns_none():
    # Synthetic label + stale index: quoting ``?path_id_9=test`` would
    # point the operator at a URL the server ignores. The hint skips the
    # line instead — see feat/verify-hint-no-synthetic-no-fallback.
    hint = VulnerabilityLogger.generate_verification_hint(
        "sqli", "https://target/only/two/segments", "path_id_9", "GET", "1'",
        param_location="path", path_index=9,
    )
    assert hint is None


def test_negative_path_index_returns_none():
    hint = VulnerabilityLogger.generate_verification_hint(
        "sqli", "https://target/a/b/c", "path_id_1", "GET", "1'",
        param_location="path", path_index=-1,
    )
    assert hint is None


def test_non_integer_path_index_returns_none():
    hint = VulnerabilityLogger.generate_verification_hint(
        "sqli", "https://target/a/b/c", "path_id_1", "GET", "1'",
        param_location="path", path_index="not-an-int",
    )
    assert hint is None


# ---------------------------------------------------------------------------
# Segment indexing: counts non-empty segments only
# ---------------------------------------------------------------------------


def test_mark_path_segment_counts_non_empty_only():
    # Leading slash produces an empty segment at split()[0]; path_index
    # counts only non-empty segments, matching analyze_path_segments_immediately.
    marked = VulnerabilityLogger._mark_path_segment(
        "https://host/one/two/three", 0, "*"
    )
    assert marked == "https://host/*/two/three"


def test_mark_path_segment_preserves_query_string():
    marked = VulnerabilityLogger._mark_path_segment(
        "https://host/a/b/c?q=1&r=2", 1, "*"
    )
    assert marked == "https://host/a/*/c?q=1&r=2"


def test_mark_path_segment_returns_none_when_index_too_large():
    assert VulnerabilityLogger._mark_path_segment(
        "https://host/only-one", 5, "*"
    ) is None


# ---------------------------------------------------------------------------
# End-to-end reproducer for the reported bug
# ---------------------------------------------------------------------------


def test_vidaxl_path_id_1_finding_no_longer_emits_query_verify():
    """Reproduces the exact case the user flagged: the crawler raised a
    SQLi finding on ``path_id_1`` for ``/g/500064/moduli-sezioni-per-divano``
    and the Verify command pointed sqlmap at a query param that the
    backend never reads. With the fix, the hint targets the path segment.
    """
    hint = VulnerabilityLogger.generate_verification_hint(
        "sqli",
        "https://www.vidaxl.it/g/500064/moduli-sezioni-per-divano",
        "path_id_1",
        method="GET",
        payload="1' AND SLEEP(5)-- -",
        param_location="path",
        path_index=1,
    )
    # The old broken hint pattern must be gone.
    assert "?path_id_1=test" not in hint
    assert "-p path_id_1" not in hint
    # The new hint marks the real injection surface with sqlmap's ``*``.
    assert "/g/*/moduli-sezioni-per-divano" in hint
    assert "sqlmap -u" in hint


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
