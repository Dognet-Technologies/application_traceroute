"""Tests for SmartCrawler._augment_with_endpoint_oneshots.

Covers the shape-based prediction that makes mass_assignment reach the
per-param dispatch even when the behavioural predictor returned nothing
for the parameter. The augmentation is also what produces the MA line
in the verbose "predicted vulnerabilities" output.

Plain-assert; runs under pytest and standalone.
"""

from __future__ import annotations

from unittest.mock import patch

from core.crawler.smart_vuln_crawler2 import SmartCrawler


def _crawler(enabled=None):
    """Stub crawler that bypasses __init__; only the predictor helper is
    exercised here."""
    c = SmartCrawler.__new__(SmartCrawler)
    c.enabled_vuln_types = enabled
    return c


def _endpoint(method='POST', param_names=('email', 'name')):
    return {
        'url': 'https://t/x',
        'method': method,
        'parameters': [{'name': n} for n in param_names],
    }


# --------------------------------------------------------------------------- #
# Shape heuristic — positive cases
# --------------------------------------------------------------------------- #

def test_ma_added_on_post_with_params():
    c = _crawler()
    out = c._augment_with_endpoint_oneshots([], _endpoint('POST'))
    types = {v['type'] for v in out}
    assert 'mass_assignment' in types
    ma = next(v for v in out if v['type'] == 'mass_assignment')
    assert ma['confidence'] == 60
    assert ma['source'] == 'shape-heuristic'


def test_ma_added_on_patch():
    c = _crawler()
    out = c._augment_with_endpoint_oneshots([], _endpoint('PATCH'))
    assert any(v['type'] == 'mass_assignment' for v in out)


def test_ma_added_on_put():
    c = _crawler()
    out = c._augment_with_endpoint_oneshots([], _endpoint('PUT'))
    assert any(v['type'] == 'mass_assignment' for v in out)


def test_ma_prediction_preserves_existing_vulns():
    c = _crawler()
    existing = [{'type': 'xss', 'confidence': 85, 'evidence': 'reflection'}]
    out = c._augment_with_endpoint_oneshots(existing, _endpoint('POST'))
    types = [v['type'] for v in out]
    assert 'xss' in types and 'mass_assignment' in types
    assert len(out) == 2


def test_ma_evidence_names_the_method_and_param_count():
    c = _crawler()
    ep = _endpoint('PATCH', param_names=('a', 'b', 'c'))
    out = c._augment_with_endpoint_oneshots([], ep)
    ma = next(v for v in out if v['type'] == 'mass_assignment')
    assert 'PATCH' in ma['evidence']
    assert '3 param' in ma['evidence']


# --------------------------------------------------------------------------- #
# Shape heuristic — negative cases
# --------------------------------------------------------------------------- #

def test_ma_not_added_on_get():
    c = _crawler()
    out = c._augment_with_endpoint_oneshots([], _endpoint('GET'))
    assert not any(v['type'] == 'mass_assignment' for v in out)


def test_ma_not_added_on_delete():
    c = _crawler()
    out = c._augment_with_endpoint_oneshots([], _endpoint('DELETE'))
    assert not any(v['type'] == 'mass_assignment' for v in out)


def test_ma_not_added_when_no_params():
    c = _crawler()
    out = c._augment_with_endpoint_oneshots([], _endpoint('POST', param_names=()))
    assert not any(v['type'] == 'mass_assignment' for v in out)


def test_ma_not_duplicated_when_already_predicted():
    c = _crawler()
    existing = [{'type': 'mass_assignment', 'confidence': 90, 'evidence': 'prior'}]
    out = c._augment_with_endpoint_oneshots(existing, _endpoint('POST'))
    mas = [v for v in out if v['type'] == 'mass_assignment']
    assert len(mas) == 1
    assert mas[0]['confidence'] == 90  # existing not overwritten


def test_ma_not_added_when_type_excluded_by_flag():
    """`-X mass_assignment` → enabled_vuln_types excludes it → augment skips."""
    c = _crawler(enabled={'xss', 'sqli'})   # mass_assignment NOT in the set
    out = c._augment_with_endpoint_oneshots([], _endpoint('POST'))
    assert not any(v['type'] == 'mass_assignment' for v in out)


def test_ma_added_when_type_explicitly_included():
    c = _crawler(enabled={'mass_assignment'})
    out = c._augment_with_endpoint_oneshots([], _endpoint('POST'))
    assert any(v['type'] == 'mass_assignment' for v in out)


# --------------------------------------------------------------------------- #
# Input tolerance
# --------------------------------------------------------------------------- #

def test_augment_tolerates_none_input():
    c = _crawler()
    out = c._augment_with_endpoint_oneshots(None, _endpoint('POST'))
    assert isinstance(out, list)
    # MA added on the POST shape even when caller passed None.
    assert any(v['type'] == 'mass_assignment' for v in out)


def test_augment_tolerates_falsy_entries():
    c = _crawler()
    out = c._augment_with_endpoint_oneshots([None, {}], _endpoint('POST'))
    # Falsy / empty entries preserved; MA appended.
    assert any(v and v.get('type') == 'mass_assignment' for v in out)


def test_augment_skips_when_module_unavailable():
    """If the MA module failed to import, no shape prediction is injected."""
    c = _crawler()
    with patch('core.crawler.smart_vuln_crawler2.MA_CONTEXT_AVAILABLE', False):
        out = c._augment_with_endpoint_oneshots([], _endpoint('POST'))
    assert not any(v['type'] == 'mass_assignment' for v in out)


# --------------------------------------------------------------------------- #
# Standalone runner
# --------------------------------------------------------------------------- #

if __name__ == "__main__":
    import sys
    mod = sys.modules[__name__]
    tests = [getattr(mod, n) for n in dir(mod) if n.startswith("test_")]
    failures = 0
    for t in tests:
        try:
            t()
        except AssertionError as e:
            failures += 1
            print(f"FAIL {t.__name__}: {e}")
        except Exception as e:  # pragma: no cover
            failures += 1
            print(f"ERROR {t.__name__}: {type(e).__name__}: {e}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    sys.exit(1 if failures else 0)
