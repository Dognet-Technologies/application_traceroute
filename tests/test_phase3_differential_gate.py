"""
Issue #83 — Phase 3 single-request discrepancies must require a REAL
differential vs a baseline, not just "status != X".

Pre-fix behaviour on www.companyreports.it live:
    [Discrepancy:Buffer Boundary] 2048 byte URL accepted
    [Discrepancy:Buffer Boundary] 4096 byte URL accepted
    [Discrepancy:Buffer Boundary] 8192 byte URL accepted
    [Discrepancy:Encoding] BOM switching accepted
    [Discrepancy:Protocol] Multiple upgrades accepted
    [Discrepancy:Cache] Found 3 unique status codes in case testing

All of these fired on ANY response that didn't match a hardcoded status
(414 / 400 / 426). A server that routes unknown paths to a generic 404
would trip every single one of them even though no parser difference
exists. Live confirmed: 7 discrepancies, 0 bypasses validated.

Fix layers:
1. New `_baseline_status_for(url)` on DiscrepancyTester — memoized.
2. URL-length / BOM / Multiple-upgrades: require the response status to
   differ from the baseline for the same URL.
3. Cache-key confusion: >1 unique status among variations is not enough.
   Require the SAME logical (lowercased path+host) to produce different
   statuses — that's a real cache quirk, not routing.

Source-anchored tests.
"""

import inspect

from core.traceroute import application_traceroute_v4 as mod


def test_baseline_status_helper_present():
    """New memoized helper on DiscrepancyTester for differential checks."""
    src = inspect.getsource(mod)
    assert 'def _baseline_status_for' in src, \
        "_baseline_status_for helper not added"
    assert '_baseline_status_cache' in src, \
        "baseline status is not memoized"


def test_url_length_check_uses_baseline_differential():
    """URL length boundary check must compare against the target baseline."""
    src = inspect.getsource(mod)
    # Look for the gate inside test_buffer_boundary_discrepancies
    assert 'baseline_status is not None and response.status_code == baseline_status' in src, \
        "URL-length check does not compare with baseline status"


def test_url_length_check_still_filters_pure_414():
    """When the server rejects outright (414), we SHOULD skip — that is
    the expected non-event (no discrepancy). The old code fell through
    to 'if response.status_code != 414', so 414 was correctly filtered.
    The new code must still filter 414 before the baseline check."""
    src = inspect.getsource(mod)
    # Look for the specific 414 continue in the new code
    assert 'if response.status_code == 414:' in src and '# Server rejected the long URL' in src


def test_bom_check_uses_baseline_differential():
    """BOM switching check must also require a differential."""
    src = inspect.getsource(mod)
    assert 'bom_baseline' in src, \
        "BOM switching check did not get baseline comparison"


def test_protocol_upgrade_check_uses_baseline_differential():
    """Multiple-upgrade check must require a differential."""
    src = inspect.getsource(mod)
    assert 'upg_baseline' in src, \
        "Multiple-upgrade check did not get baseline comparison"


def test_cache_key_requires_same_logical_path_divergence():
    """Cache-key confusion must require SAME logical (lowercased path+host)
    producing DIFFERENT statuses — not just 'any 2 distinct statuses'."""
    src = inspect.getsource(mod)
    assert 'true_discrepancies' in src, \
        "cache-key check does not filter by same-logical-path divergence"
    # Normalization step is the signature of the fix
    assert '(path_part.lower(), host_part.lower())' in src, \
        "cache-key check does not normalize path/host for grouping"


def test_discrepancy_description_includes_baseline_context():
    """When the discrepancy IS reported, the description must include the
    baseline context so the operator knows WHY it's flagged (what differs
    from the baseline). Pre-fix descriptions just said 'URL accepted at
    N bytes' without context."""
    src = inspect.getsource(mod)
    # Look for the new description shape — 'baseline was' appears in
    # multiple locations
    assert "(baseline was" in src, \
        "discrepancy descriptions do not surface baseline context"
