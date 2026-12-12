"""
Issue #78 — engine init status must be honest.

Pre-fix: the IntelligentBypassValidator ctor degrades to "basic validation"
when its internal ResponseDifferentialAnalyzer fails (timeouts on flaky
targets), prints its own ⚠️ + ℹ️ lines, and returns without raising.
The outer code then unconditionally printed "✅ Advanced engines
initialized successfully" — directly contradicting the two warning lines
right above.

Fix: inspect the validator's `differential_analyzer` attribute after init
and print either the ✅ line or a 🟡 "BASIC — baseline not established"
line.

Source-anchored tests.
"""

import inspect

from core.traceroute import application_traceroute_v4 as mod


def test_degraded_branch_present():
    """When the validator's differential_analyzer is None, print a BASIC
    label, not the unconditional success message."""
    src = inspect.getsource(mod)
    assert 'validator_degraded' in src, \
        "validator degradation flag not computed"
    assert "'differential_analyzer', None) is None" in src, \
        "degradation check does not probe the validator's "\
        "differential_analyzer attribute"


def test_basic_label_mentions_no_baseline():
    """The user must see WHY basic mode was chosen (no baseline), not a
    generic 'engine failed' string."""
    src = inspect.getsource(mod)
    assert 'BASIC — baseline not established' in src, \
        "degraded status line missing the root-cause hint"


def test_success_path_still_present():
    """Non-degraded path still shows the ✅ success line."""
    src = inspect.getsource(mod)
    assert '✅ Advanced engines initialized successfully' in src, \
        "the non-degraded success branch must still print the ✅ line"


def test_degraded_marker_uses_yellow_circle_not_green_tick():
    """Visual signal should reflect the degradation. 🟡 vs ✅."""
    src = inspect.getsource(mod)
    # Grep for the exact degraded line prefix
    assert '🟡 Advanced engines initialized' in src, \
        "degraded status line must use 🟡 instead of ✅"
