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


def _crawler(enabled=None, tech_hints=None):
    """Stub crawler that bypasses __init__; only the predictor helper is
    exercised here. Tech hints default to empty so SSPP/CORS predictions
    depend on content-type and the enabled set only."""
    c = SmartCrawler.__new__(SmartCrawler)
    c.enabled_vuln_types = enabled
    c.technology_hints = tech_hints or {}
    return c


def _endpoint(method='POST', param_names=('email', 'name'),
              content_type=None, body_type=None):
    ep = {
        'url': 'https://t/x',
        'method': method,
        'parameters': [{'name': n} for n in param_names],
    }
    if content_type is not None:
        ep['content_type'] = content_type
    if body_type is not None:
        ep['body_type'] = body_type
    return ep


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
    types = {v['type'] for v in out}
    # The original xss entry must still be present and intact.
    assert 'xss' in types
    xss = next(v for v in out if v['type'] == 'xss')
    assert xss['confidence'] == 85 and xss['evidence'] == 'reflection'
    # Both endpoint-level one-shots we can add on a non-Node/non-JSON
    # POST are MA and CORS (SSPP only fires on shape match).
    assert 'mass_assignment' in types
    assert 'cors' in types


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
# Prototype pollution shape heuristic
# --------------------------------------------------------------------------- #

def test_sspp_predicted_on_nodejs_tech_hint():
    c = _crawler(tech_hints={'language': 'nodejs'})
    out = c._augment_with_endpoint_oneshots([], _endpoint('GET'))
    sspp = next((v for v in out if v['type'] == 'prototype_pollution'), None)
    assert sspp is not None
    assert sspp['confidence'] == 60
    assert sspp['source'] == 'shape-heuristic'
    assert 'nodejs' in sspp['evidence']


def test_sspp_predicted_on_express_framework_hint():
    c = _crawler(tech_hints={'language': 'unknown', 'framework': 'express'})
    out = c._augment_with_endpoint_oneshots([], _endpoint('GET'))
    assert any(v['type'] == 'prototype_pollution' for v in out)


def test_sspp_predicted_on_json_content_type_endpoint():
    c = _crawler()
    ep = _endpoint('POST', content_type='application/json')
    out = c._augment_with_endpoint_oneshots([], ep)
    sspp = next((v for v in out if v['type'] == 'prototype_pollution'), None)
    assert sspp is not None
    assert sspp['confidence'] == 60


def test_sspp_predicted_on_json_body_type_endpoint():
    c = _crawler()
    ep = _endpoint('POST', body_type='json')
    out = c._augment_with_endpoint_oneshots([], ep)
    assert any(v['type'] == 'prototype_pollution' for v in out)


def test_sspp_not_predicted_on_plain_html_endpoint():
    """No Node tech hint, no JSON content-type: SSPP dispatch would skip
    (its own gate requires one of the two), so predicting it here would
    be misleading."""
    c = _crawler()
    out = c._augment_with_endpoint_oneshots([], _endpoint('GET'))
    assert not any(v['type'] == 'prototype_pollution' for v in out)


def test_sspp_not_predicted_when_type_excluded():
    c = _crawler(enabled={'xss'}, tech_hints={'language': 'nodejs'})
    out = c._augment_with_endpoint_oneshots([], _endpoint('GET'))
    assert not any(v['type'] == 'prototype_pollution' for v in out)


def test_sspp_skipped_when_module_unavailable():
    c = _crawler(tech_hints={'language': 'nodejs'})
    with patch('core.crawler.smart_vuln_crawler2.PP_CONTEXT_AVAILABLE', False):
        out = c._augment_with_endpoint_oneshots([], _endpoint('GET'))
    assert not any(v['type'] == 'prototype_pollution' for v in out)


# --------------------------------------------------------------------------- #
# CORS universal predictor
# --------------------------------------------------------------------------- #

def test_cors_predicted_on_any_method():
    # The augment helper dedups per endpoint URL, so to test each method
    # in isolation we vary the URL path per iteration. A real scan sees
    # one augmentation per endpoint; the detector dedups on URL the same
    # way, so verbose output stays consistent with the actual dispatch.
    c = _crawler()
    for method in ('GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD'):
        ep = _endpoint(method)
        ep['url'] = f'https://t/x/{method.lower()}'
        out = c._augment_with_endpoint_oneshots([], ep)
        cors = next((v for v in out if v['type'] == 'cors'), None)
        assert cors is not None, f'CORS missing on {method}'
        assert cors['confidence'] == 55
        assert cors['source'] == 'shape-heuristic'


def test_cors_predicted_without_params():
    c = _crawler()
    out = c._augment_with_endpoint_oneshots([], _endpoint('GET', param_names=()))
    assert any(v['type'] == 'cors' for v in out)


def test_cors_not_predicted_when_type_excluded():
    c = _crawler(enabled={'xss', 'sqli'})   # cors NOT in the set
    out = c._augment_with_endpoint_oneshots([], _endpoint('GET'))
    assert not any(v['type'] == 'cors' for v in out)


def test_cors_added_when_type_explicitly_included():
    c = _crawler(enabled={'cors'})
    out = c._augment_with_endpoint_oneshots([], _endpoint('GET'))
    assert any(v['type'] == 'cors' for v in out)


def test_cors_not_duplicated_when_already_predicted():
    c = _crawler()
    existing = [{'type': 'cors', 'confidence': 95, 'evidence': 'prior'}]
    out = c._augment_with_endpoint_oneshots(existing, _endpoint('GET'))
    corses = [v for v in out if v['type'] == 'cors']
    assert len(corses) == 1
    assert corses[0]['confidence'] == 95


def test_cors_skipped_when_module_unavailable():
    c = _crawler()
    with patch('core.crawler.smart_vuln_crawler2.CORS_CONTEXT_AVAILABLE', False):
        out = c._augment_with_endpoint_oneshots([], _endpoint('GET'))
    assert not any(v['type'] == 'cors' for v in out)


# --------------------------------------------------------------------------- #
# Interaction: all three one-shots on a prime target
# --------------------------------------------------------------------------- #

def test_all_three_predicted_on_node_post_json_endpoint():
    """The classic SSPP scenario: Node.js backend, POST JSON body, known
    params. MA + SSPP + CORS should all appear with their expected scores."""
    c = _crawler(tech_hints={'language': 'nodejs'})
    ep = _endpoint('POST', body_type='json')
    out = c._augment_with_endpoint_oneshots([], ep)
    types = {v['type'] for v in out}
    assert types == {'mass_assignment', 'prototype_pollution', 'cors'}
    scores = {v['type']: v['confidence'] for v in out}
    assert scores == {'mass_assignment': 60, 'prototype_pollution': 60, 'cors': 55}


def test_only_cors_predicted_on_plain_get_endpoint():
    """A GET endpoint with no state-change shape and no Node/JSON signal
    gets CORS only — the universal one-shot."""
    c = _crawler()
    out = c._augment_with_endpoint_oneshots([], _endpoint('GET'))
    types = {v['type'] for v in out}
    assert types == {'cors'}


# --------------------------------------------------------------------------- #
# Verbose-dedup across parameters of the same endpoint
# --------------------------------------------------------------------------- #

def test_oneshot_predictions_appear_only_once_per_endpoint_url():
    """A 3-param POST endpoint triggers augment 3 times (once per param);
    the one-shot predictions (MA, CORS) must appear only on the FIRST
    call so the verbose predicted-vulnerabilities print does not repeat
    them on every param of a 20-input form."""
    c = _crawler()
    ep = _endpoint('POST')  # same URL across the 3 calls
    first = c._augment_with_endpoint_oneshots([], ep)
    second = c._augment_with_endpoint_oneshots([], ep)
    third = c._augment_with_endpoint_oneshots([], ep)
    # First call carries both one-shots.
    assert any(v['type'] == 'cors' for v in first)
    assert any(v['type'] == 'mass_assignment' for v in first)
    # Second and third calls on the same endpoint URL are empty-augment:
    # dispatch runs once per URL anyway, no need to repeat the lines.
    assert all(v['type'] not in ('cors', 'mass_assignment') for v in second)
    assert all(v['type'] not in ('cors', 'mass_assignment') for v in third)


def test_oneshot_predictions_distinct_per_different_endpoint_url():
    """The dedup is per-URL: two DIFFERENT endpoints each get their own
    one-shot predictions, even on the same crawler instance."""
    c = _crawler()
    a = _endpoint('POST'); a['url'] = 'https://t/a'
    b = _endpoint('POST'); b['url'] = 'https://t/b'
    out_a = c._augment_with_endpoint_oneshots([], a)
    out_b = c._augment_with_endpoint_oneshots([], b)
    assert any(v['type'] == 'cors' for v in out_a)
    assert any(v['type'] == 'cors' for v in out_b)


def test_oneshot_predictions_preserve_caller_supplied_vulns_on_dedup():
    """A dedup hit must still return the caller's own vulns untouched."""
    c = _crawler()
    ep = _endpoint('POST')
    c._augment_with_endpoint_oneshots([], ep)  # warm the dedup set
    callers = [{'type': 'xss', 'confidence': 85, 'evidence': 'reflection'}]
    out = c._augment_with_endpoint_oneshots(callers, ep)
    # Caller's xss survives, no one-shot pollution on second call.
    assert out == callers


# --------------------------------------------------------------------------- #
# Wordlist-mapper guard
# --------------------------------------------------------------------------- #

def test_wordlist_mapper_returns_empty_for_oneshot_types():
    """Asking the mapper for a wordlist of a one-shot detector must return
    an empty list, not raise — these detectors run self-contained logic
    and the mapper is a category error for them."""
    from core.crawler.smart_vuln_crawler2 import WordlistMapper
    wm = WordlistMapper.__new__(WordlistMapper)
    for t in ('cors', 'prototype_pollution', 'mass_assignment',
              'hpp', 'graphql', 'jwt', 'race', 'idor', 'file_upload'):
        assert wm.get_wordlists_for_vulnerability(t) == [], (
            f'wordlist lookup for one-shot type {t} should be empty')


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
