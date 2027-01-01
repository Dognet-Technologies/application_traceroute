"""Dedup for path-segment params is keyed by the segment VALUE, not by
the synthetic label.

The label ``path_id_N`` / ``path_uuid_N`` / ``path_b64_N`` / ``path_token_N``
is coined by ``analyze_path_segments_immediately`` for the N-th
injectable path segment. That label collides across every URL that
shares the same URL template (``/g/594/…``, ``/g/500064/…``, …): they
all coin ``path_id_1`` for their first numeric segment.

Before this fix, ``should_test_parameter`` keyed the dedup counter on
``(param_name, vuln_type)``. Result: after
``effective_limit`` distinct ``/g/<id>/<slug>`` URLs had been tested,
every subsequent category page was skipped with "already tested" —
silent coverage miss for IDOR in particular, where varied IDs are
essential.

The fix keys on ``(param_name, vuln_type, param_value)`` when
``param_value`` is passed. The caller
(``test_vulnerability_immediately``) derives ``param_value`` via the
new ``_dedup_param_value`` helper: the segment value for path params,
``None`` for query/body params (legacy behaviour preserved there).
"""

from __future__ import annotations

import sys
import unittest.mock as mock
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "security-testing-suite"))

from core.crawler.smart_vuln_crawler2 import SmartCrawler  # noqa: E402


def _bare_crawler():
    c = SmartCrawler.__new__(SmartCrawler)
    c.tested_params_vulns = {}
    c.verbose = False
    return c


# ---------------------------------------------------------------------------
# 1. The centralized dedup-value helper
# ---------------------------------------------------------------------------


def test_dedup_value_is_segment_value_for_path_params():
    p = {'name': 'path_id_1', 'location': 'path', 'value_sample': '594',
         'path_index': 1}
    assert SmartCrawler._dedup_param_value(p) == '594'


def test_dedup_value_is_none_for_query_params():
    assert SmartCrawler._dedup_param_value(
        {'name': 'id', 'location': 'query'}
    ) is None


def test_dedup_value_is_none_for_body_params():
    assert SmartCrawler._dedup_param_value(
        {'name': 'email', 'location': 'body'}
    ) is None


def test_dedup_value_stringifies_numeric_segment():
    """``value_sample`` may come in as an int; the dedup set must compare
    like with like to avoid silent misses ('594' vs 594)."""
    p = {'name': 'path_id_1', 'location': 'path', 'value_sample': 594}
    assert SmartCrawler._dedup_param_value(p) == '594'


def test_dedup_value_is_none_when_path_param_missing_value_sample():
    p = {'name': 'path_id_1', 'location': 'path'}
    assert SmartCrawler._dedup_param_value(p) is None


# ---------------------------------------------------------------------------
# 2. Same label, different values → independent dedup counters
# ---------------------------------------------------------------------------


def test_different_path_values_do_not_share_the_counter():
    """The exact vidaxl case: ``path_id_1`` on ``/g/594`` being tested
    must NOT mark ``path_id_1`` on ``/g/500064`` as tested."""
    c = _bare_crawler()

    # Test SQLi on /g/594 with path_id_1 = 594
    c.mark_parameter_tested(
        'path_id_1', 'sqli',
        url='https://target/g/594/illuminazione',
        param_value='594',
    )

    # Same label, same vuln_type, DIFFERENT value: must still be testable.
    assert c.should_test_parameter(
        'path_id_1', 'sqli',
        url='https://target/g/500064/moduli-sezioni-per-divano',
        param_value='500064',
    ) is True


def test_same_path_value_on_same_url_is_skipped():
    c = _bare_crawler()
    c.mark_parameter_tested(
        'path_id_1', 'sqli',
        url='https://target/g/594/illuminazione',
        param_value='594',
    )
    # Exact same (label, type, value, URL) → skip (already tested there).
    assert c.should_test_parameter(
        'path_id_1', 'sqli',
        url='https://target/g/594/illuminazione',
        param_value='594',
    ) is False


def test_counter_does_not_saturate_across_many_distinct_values():
    """With the old code, after ``effective_limit`` URLs on ``path_id_1``
    every subsequent URL was skipped regardless of value. With per-value
    dedup, each new value gets its own fresh counter."""
    c = _bare_crawler()

    # Saturate the counter for value '594' by marking it on many URLs.
    for i in range(200):
        c.mark_parameter_tested(
            'path_id_1', 'sqli',
            url=f'https://target/g/594/slug{i}',
            param_value='594',
        )

    # A brand new value must still be testable on a brand new URL.
    assert c.should_test_parameter(
        'path_id_1', 'sqli',
        url='https://target/g/999999/another-slug',
        param_value='999999',
        max_tests_per_param=30,
    ) is True


# ---------------------------------------------------------------------------
# 3. Query/body params: legacy semantics preserved (param_value=None)
# ---------------------------------------------------------------------------


def test_query_param_dedup_still_by_label_when_value_is_none():
    """No regression for the common case: ``?id=...`` across many URLs
    still shares one counter, capped by effective_limit."""
    c = _bare_crawler()

    # Mark ?id= as tested on two URLs (different shapes but same handler)
    c.mark_parameter_tested(
        'id', 'sqli', url='https://target/item/view',
        param_value=None,
    )
    c.mark_parameter_tested(
        'id', 'sqli', url='https://target/item/edit',
        param_value=None,
    )

    # Third URL, small cap → legacy behaviour saturates.
    assert c.should_test_parameter(
        'id', 'sqli', url='https://target/item/delete',
        param_value=None, max_tests_per_param=2,
    ) is False


def test_query_param_callers_that_omit_param_value_get_legacy_key():
    """The default ``param_value=None`` means existing callers that never
    pass the new kwarg keep the old key shape — no surprise breakage."""
    c = _bare_crawler()
    c.mark_parameter_tested('id', 'sqli', url='https://t/x')
    assert c.should_test_parameter(
        'id', 'sqli', url='https://t/x',
    ) is False
    # And the key stored under the legacy shape is the same 3-tuple
    # with None as the value slot.
    assert ('id', 'sqli', None) in c.tested_params_vulns


# ---------------------------------------------------------------------------
# 4. Mark and should_test use the same key — no drift
# ---------------------------------------------------------------------------


def test_mark_and_should_test_agree_on_key_shape_for_path_param():
    """Regression guard: if one uses a 2-tuple and the other a 3-tuple
    they silently diverge and either saturate instantly or never."""
    c = _bare_crawler()
    c.mark_parameter_tested(
        'path_id_1', 'idor',
        url='https://t/g/594/s', param_value='594',
    )
    # Same call site: should_test_parameter with same (label, type, value)
    # on the SAME url must see the mark.
    assert c.should_test_parameter(
        'path_id_1', 'idor',
        url='https://t/g/594/s', param_value='594',
    ) is False


# ---------------------------------------------------------------------------
# 5. Effective-limit applies PER value for path params
# ---------------------------------------------------------------------------


def test_limit_is_enforced_within_each_value_group():
    """Inside a single value the limit still protects against loops —
    the per-value fix widens coverage across values, not within one."""
    c = _bare_crawler()

    # Same value '594' on many different URLs (theoretical — same ID in
    # multiple paths) — limit should still apply within that group.
    for i in range(5):
        c.mark_parameter_tested(
            'path_id_1', 'sqli',
            url=f'https://target/view/594/item{i}',
            param_value='594',
        )

    assert c.should_test_parameter(
        'path_id_1', 'sqli',
        url='https://target/view/594/item99',
        param_value='594',
        max_tests_per_param=5,
    ) is False

    # But a DIFFERENT value must still go through untouched.
    assert c.should_test_parameter(
        'path_id_1', 'sqli',
        url='https://target/view/999/item0',
        param_value='999',
        max_tests_per_param=5,
    ) is True


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
