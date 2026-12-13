"""
Issue #70 — tag every bypass with a `purpose` field (access / idor)
so downstream callers can pick the right one for the right scenario
and future generators have a place to specialize.

Pure metadata, no behaviour change.
"""

from core.traceroute.application_traceroute_v4 import BypassGenerator


def _gen(discrepancies=None, stack_info=None, forbidden_endpoint=''):
    return BypassGenerator(
        discrepancies or [], stack_info or {}, forbidden_endpoint)


def test_default_purpose_is_access():
    g = _gen()
    b = {'id': 'bypass_1', 'type': 'Header Confusion', 'url': 'http://t/admin'}
    assert g._purpose_for_bypass(b) == 'access'


def test_explicit_purpose_on_bypass_wins():
    g = _gen()
    b = {'id': 'bypass_1', 'type': 'Path Normalization',
         'url': 'http://t/users/2', 'purpose': 'idor'}
    assert g._purpose_for_bypass(b) == 'idor'


def test_explicit_purpose_on_discrepancy_wins_over_default():
    g = _gen()
    b = {'id': 'bypass_1', 'type': 'Path Normalization',
         'url': 'http://t/admin',
         'discrepancy': {'description': 'nothing', 'purpose': 'idor'}}
    assert g._purpose_for_bypass(b) == 'idor'


def test_invalid_purpose_value_falls_back_to_access():
    g = _gen()
    b = {'id': 'bypass_1', 'type': 'Header Confusion',
         'url': 'http://t/admin', 'purpose': 'nonsense'}
    assert g._purpose_for_bypass(b) == 'access'


def test_idor_heuristic_from_url_shape():
    g = _gen()
    b = {'id': 'bypass_1', 'type': 'Path Normalization',
         'url': 'http://t/admin/../users/5'}
    assert g._purpose_for_bypass(b) == 'idor'


def test_idor_heuristic_from_description():
    g = _gen()
    b = {'id': 'bypass_1', 'type': 'Path Normalization',
         'url': 'http://t/admin',
         'discrepancy': {'description': 'IDOR pivot via encoded separator'}}
    assert g._purpose_for_bypass(b) == 'idor'


def test_generate_all_bypasses_tags_each_bypass_with_purpose(monkeypatch):
    """End-to-end: run the generator over a single Path discrepancy (the
    cheapest to synthesise) and assert every emitted bypass carries a
    `purpose` field with a valid value."""
    discrepancy = {
        'type': 'Path Normalization',
        'variant': '/admin/..;/',
        'test_url': 'http://t/admin/..;/',
        'forbidden_url': 'http://t/admin',
        'severity': 'HIGH',
    }
    g = _gen(discrepancies=[discrepancy], forbidden_endpoint='http://t/admin')
    # Silence Phase 4 banner
    import builtins
    orig_print = builtins.print
    monkeypatch.setattr(builtins, 'print', lambda *a, **k: None)
    try:
        result = g.generate_all_bypasses()
    finally:
        monkeypatch.setattr(builtins, 'print', orig_print)
    # Exactly one bypass expected for this synthetic discrepancy
    assert len(result) == 1
    b = result[0]
    assert 'purpose' in b, "bypass missing purpose field"
    assert b['purpose'] in g._VALID_PURPOSES, \
        f"bypass purpose '{b['purpose']}' outside _VALID_PURPOSES"
    assert b['purpose'] == 'access', \
        "a plain path bypass should default to 'access', not 'idor'"


def test_purpose_constants_exposed():
    """Public constants available for other modules."""
    assert BypassGenerator.PURPOSE_ACCESS == 'access'
    assert BypassGenerator.PURPOSE_IDOR == 'idor'
    assert BypassGenerator._VALID_PURPOSES == frozenset({'access', 'idor'})
