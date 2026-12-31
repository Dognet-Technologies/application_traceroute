"""Regression tests for ``vulnerability_verifier._semantic_similarity``.

Covers the two properties the function must hold at once:

1. **Divergence anywhere is preserved** — a real difference that lies BEYOND a
   long identical prefix must still pull the ratio down. A naive head
   truncation (``text[:N]``) would report two such responses as identical
   (ratio 1.0) and silently drop the boolean/length differential signal used by
   ``SQLiVerifier`` Check 4. This is the false negative this module guards.
2. **Dynamic-token parity with the crawler's differ** — pages that differ only
   by a cache-buster / version hash or a log timestamp must read as identical,
   matching ``SemanticResponseDiffer`` in the crawler.
"""

import difflib

from core.vulnerability_verifier import _semantic_similarity, _SIMILARITY_MAX_CHARS


def _naive_head_truncate(a, b, n):
    """The REJECTED approach, reproduced here only to prove the regression it
    would introduce (used for contrast, never shipped)."""
    return difflib.SequenceMatcher(None, a[:n], b[:n]).ratio()


# --------------------------------------------------------------------------- #
# Property 1: late divergence is not hidden
# --------------------------------------------------------------------------- #

def test_late_divergence_beyond_prefix_is_detected():
    """A large divergence after an identical 8k header must keep the ratio low.

    A flat ``[:5000]`` truncation would see only the identical header and report
    1.0 (false negative); the prefix/suffix-trim approach compares the whole
    body at bounded cost and reports the true (low) similarity.
    """
    header = "A" * 8000  # identical boilerplate, longer than any flat head cap
    base = header + "normal page"
    injected = header + "ERROR " * 4000  # big error dump only in the response

    sim = _semantic_similarity(base, injected)
    assert sim < 0.7, f"late divergence missed: similarity={sim:.3f}"

    # The naive head truncation WOULD have missed it — guard against regressing
    # back to it.
    naive = _naive_head_truncate(base, injected, 5000)
    assert naive >= 0.7, "sanity: naive truncation hides the divergence (1.0)"


def test_near_identical_large_body_reads_high():
    """Two large renders of the same page differing only in a short middle must
    read as highly similar (well above the 0.7 branch threshold).

    difflib's default ``autojunk`` heuristic misleads on the repetitive bulk
    (it refuses to anchor on "popular" characters and reports a spuriously LOW
    ratio, a false positive on the <0.7 branch). Trimming the common
    prefix/suffix removes that bulk before the matcher sees it, so the honest,
    high value survives.
    """
    base = "X" * 3000 + "left branch content here" + "Z" * 3000
    injected = "X" * 3000 + "right different content!!" + "Z" * 3000
    got = _semantic_similarity(base, injected)
    assert got > 0.95, f"near-identical body read as {got:.3f} (autojunk distortion?)"


def test_identical_bodies_are_one():
    assert _semantic_similarity("same body", "same body") == 1.0


def test_both_empty_is_one():
    assert _semantic_similarity("", "") == 1.0


def test_none_inputs_are_zero():
    assert _semantic_similarity(None, "x") == 0.0
    assert _semantic_similarity("x", None) == 0.0


# --------------------------------------------------------------------------- #
# Property 2: dynamic-token parity (no false positives on volatile content)
# --------------------------------------------------------------------------- #

def test_cache_buster_only_difference_reads_identical():
    base = '<link href="/a.css?v=100001">' + "body " * 50
    resp = '<link href="/a.css?v=999999">' + "body " * 50
    assert _semantic_similarity(base, resp) >= 0.99


def test_log_timestamp_only_difference_reads_identical():
    base = "<p>Last request: 31/Dec/2026:13:29:51</p>" + "x" * 300
    resp = "<p>Last request: 31/Dec/2026:14:02:10</p>" + "x" * 300
    assert _semantic_similarity(base, resp) >= 0.99


def test_real_sql_error_still_diverges():
    """A genuine error page must stay well below the 0.7 branch threshold."""
    base = "<html><body>Welcome, here are your 10 products.</body></html>"
    resp = ("<html><body>You have an error in your SQL syntax; check the manual "
            "near '1''' at line 1</body></html>")
    assert _semantic_similarity(base, resp) < 0.7


# --------------------------------------------------------------------------- #
# Cost bound: the differing region fed to the quadratic matcher is capped
# --------------------------------------------------------------------------- #

def test_large_fully_different_bodies_are_bounded_and_low():
    """Two large, unrelated bodies: no common affix, so each middle is capped to
    ``_SIMILARITY_MAX_CHARS`` before the O(n*m) matcher runs. The result must be
    a valid low ratio (and, implicitly, computed without stalling)."""
    a = "".join(chr(33 + (i * 7) % 90) for i in range(60000))
    b = "".join(chr(33 + (i * 13) % 90) for i in range(60000))
    sim = _semantic_similarity(a, b)
    assert 0.0 <= sim < 0.7
    assert _SIMILARITY_MAX_CHARS >= 1000  # guard against an accidental tiny cap
